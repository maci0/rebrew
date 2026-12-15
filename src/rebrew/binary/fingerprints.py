"""fingerprints.py: Content fingerprint bundle for a target binary.

Derives the hashes and layout signatures that identify a binary build:
streamed file digests (MD5 / SHA1 / SHA256 / SHA512 / SHA3-224 / SHA3-256 /
SHA3-384 / SHA3-512 / CRC32), the Mandiant import hash, the PE export hash,
the MSVC Rich-header hash, per-section Shannon entropy, and, when a backend
is importable, TLSH or ssdeep fuzzy hashes. The available optional backends
determine which fuzzy hash fields appear.

LIEF's ``RichHeader`` splits the comp-id dword into ``id`` / ``build_id``
and does not expose the on-disk XORed pair, so the Rich header is decoded
from the DOS stub and re-encoded through :func:`rich_header_bytes_from_parts`
to pin the byte layout the hash covers.

Usage:
    rebrew binary fingerprints [binary]
"""

from __future__ import annotations

import logging
import sys
import threading
import time
lazy import hashlib
lazy import importlib
lazy import importlib.util
lazy import math
lazy import struct
lazy import zlib
lazy from collections import Counter
lazy from collections.abc import Iterable
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_ERROR,
    TargetOption,
    console,
    error_exit,
    json_print,
    resolve_binary_arg,
    untrusted_ident,
)
from rebrew.errors import RebrewError
lazy from rebrew.formats.binary_loader import lief
lazy from rebrew.utils import TerminalTable, floor_places, fold_ident, numpy_module, try_parse_int

log = logging.getLogger(__name__)

#: Stream chunk for :func:`file_hashes`: the file is read in these slices
#: so a large binary never lands in memory as one object.
_CHUNK_SIZE = 1 << 20

#: Section of the PE DOS stub scanned for the Rich header markers.
_DOS_STUB_SCAN = 0x400

#: Bytes of the canonical Rich header between ``DanS`` and the first entry
#: (three padding dwords).
_RICH_PADDING = 12

#: ``DanS`` as a little-endian dword; on disk it is stored XORed with the key.
_DANS = int.from_bytes(b"DanS", "little")


class FingerprintError(RebrewError, RuntimeError):
    """A binary carries a PE header that no backend could parse.

    A non-PE returns no PE facts. A recognized but unparseable PE raises
    this exception so callers can report the parse failure.
    """


def _is_pe_file(path: Path) -> bool:
    """True when LIEF recognizes *path* as a PE signature (even if truncated)."""

    try:
        return bool(lief.is_pe(str(path)))
    except Exception as exc:
        log.warning("LIEF is_pe probe failed for %s: %s", path, exc)
        return False


def _parse_pe(path: Path) -> Any | None:
    """Parse *path* as a PE via LIEF, or ``None`` when it is not a PE.

    One ``PE.parse`` suffices: LIEF returns ``None`` (not an exception) for a
    non-PE, so a preceding ``is_pe`` probe only re-read the header bytes.
    """
    if not path.exists():
        return None

    try:
        parser_cfg = lief.PE.ParserConfig()
        parser_cfg.parse_exports = True
        parser_cfg.parse_imports = True
        parser_cfg.parse_rsrc = False
        parser_cfg.parse_reloc = False
        parser_cfg.parse_signature = False
        parser_cfg.parse_exceptions = False
        parser_cfg.parse_arm64x_binary = False
        pe = lief.PE.parse(str(path), parser_cfg)
    except Exception as exc:
        log.debug("LIEF rejected %s: %s", path, exc)
        return None
    return pe


def _parse_pe_or_raise(path: Path) -> Any:
    """:func:`_parse_pe`, but a PE LIEF cannot parse raises.

    A plain ``None`` for every failure made a truncated or corrupt PE
    indistinguishable from an import-less one, so the caller saw "no
    imports, no sections" instead of a parse error.
    """
    pe = _parse_pe(path)
    if pe is None and _is_pe_file(path):
        raise FingerprintError(
            f"cannot parse {path} as a PE: the PE header is present but the "
            "format backend rejected the image (truncated or corrupt file?)"
        )
    return pe


def file_hashes(path: str | Path) -> dict[str, str]:
    """Return the streamed file digests for *path*.

    ``md5`` / ``sha1`` / ``sha256`` / ``sha512`` plus the SHA-3 family
    (``sha3_224`` / ``sha3_256`` / ``sha3_384`` / ``sha3_512``) and ``crc32``.
    The file is streamed once in :data:`_CHUNK_SIZE` chunks, feeding every
    digest.  ``crc32`` is the zlib CRC-32 rendered as 8 lowercase hex digits.
    Raises ``FileNotFoundError`` when *path* does not exist.
    """
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    sha3_224 = hashlib.sha3_224()
    sha3_256 = hashlib.sha3_256()
    sha3_384 = hashlib.sha3_384()
    sha3_512 = hashlib.sha3_512()
    crc = 0
    digests = (md5, sha1, sha256, sha512, sha3_224, sha3_256, sha3_384, sha3_512)
    crc32 = zlib.crc32
    with Path(path).open("rb") as f:
        while chunk := f.read(_CHUNK_SIZE):
            for digest in digests:
                digest.update(chunk)
            crc = crc32(chunk, crc)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
        "sha3_224": sha3_224.hexdigest(),
        "sha3_256": sha3_256.hexdigest(),
        "sha3_384": sha3_384.hexdigest(),
        "sha3_512": sha3_512.hexdigest(),
        "crc32": f"{crc & 0xFFFFFFFF:08x}",
    }


def _imphash_from_pe(pe: Any) -> str | None:
    """Mandiant/pefile import hash from an already-parsed LIEF PE, or ``None``."""

    digest = lief.PE.get_imphash(pe, lief.PE.IMPHASH_MODE.PEFILE)
    return str(digest) if digest else None


def imphash(path: str | Path) -> str | None:
    """Mandiant import hash of a PE, or ``None``.

    Parses the import table directly (LIEF) instead of
    :func:`rebrew.formats.import_table.parse_imports`, which drops ordinal imports:
    every entry keeps its declaration order and ordinals become
    ``dll.ord<N>``.  Returns ``None`` for a missing, non-PE, or import-less
    binary.  Raises :class:`FingerprintError` for a PE that cannot be
    parsed, rather than reporting it as import-less.
    """
    pe = _parse_pe_or_raise(Path(path))
    if pe is None:
        return None
    return _imphash_from_pe(pe)


def export_hash_from_pairs(pairs: Iterable[tuple[int, str]]) -> str:
    """SHA-256 over a PE export table's ``ordinal:name`` records.

    Each record is ``<ordinal>:<folded name>`` (:func:`fold_ident`: NFC,
    then casefold, so NFD and NFC spellings and ``\u00df``/``SS`` collide
    as one export); records are sorted lexicographically and joined with
    newlines, so the hash depends on the export set rather than the
    table's on-disk order.  No exports hashes the empty string, which
    keeps the value stable for a stripped binary.
    """
    lines = sorted(
        f"{ordinal}:{name.casefold() if name.isascii() else fold_ident(name)}"
        for ordinal, name in pairs
    )
    # Stream in bounded blocks instead of materialising one joined string the
    # size of every export record, while avoiding 2*N OpenSSL update calls.
    digest = hashlib.sha256()
    block_size = 256
    for start in range(0, len(lines), block_size):
        if start:
            digest.update(b"\n")
        # ``surrogatepass``: a name read from a binary or filesystem with
        # ``surrogateescape`` (one lone surrogate per non-UTF-8 byte, e.g. a
        # cp1252 export name) has no strict UTF-8 form and crashed here.
        # Valid text encodes identically either way, so stored hashes stand.
        digest.update("\n".join(lines[start : start + block_size]).encode("utf-8", "surrogatepass"))
    return digest.hexdigest()


def _export_hash_from_pe(pe: Any) -> str | None:
    """Export hash from an already-parsed LIEF PE, or ``None``."""
    try:
        table = pe.get_export()
    except AttributeError, TypeError, ValueError, RuntimeError:
        table = None
    if table is None:
        # LIEF returns None for an image with no export directory: a real
        # "no exports" answer, not an unreadable table.
        if not getattr(pe, "has_exports", False):
            return export_hash_from_pairs([])
        return None
    entries = getattr(table, "entries", None)
    if entries is None:
        return None
    pairs: list[tuple[int, str]] = []
    pairs_append = pairs.append
    for entry in entries:
        # try_parse_int: bare int() truncates a float ordinal (12.9 -> 12),
        # reads True as 1, and raises on None/NaN. A missing ordinal keeps
        # the historical 0 default; a present but bad/negative one is
        # skipped rather than hashed under an invented ordinal.
        raw_ordinal = getattr(entry, "ordinal", None)
        if raw_ordinal is None:
            ordinal = 0
        elif type(raw_ordinal) is int:
            if raw_ordinal < 0:
                continue
            ordinal = raw_ordinal
        else:
            parsed = try_parse_int(raw_ordinal)
            if parsed is None or parsed < 0:
                continue
            ordinal = parsed
        raw_name = getattr(entry, "name", "")
        name = raw_name if type(raw_name) is str else (str(raw_name) if raw_name else "")
        pairs_append((ordinal, name))
    return export_hash_from_pairs(pairs)


def export_hash(path: str | Path) -> str | None:
    """SHA-256 over the PE export table of *path*, or ``None``.

    ``None`` means the file is missing, is not a PE, or carries an export
    directory LIEF reports but cannot expose; a readable PE without exports
    hashes the empty string.  An ordinal-only export keeps its ordinal and an
    empty name; a forwarded export keeps its record too, since the entry
    identifies the export regardless of the address resolving in another
    module.  Raises :class:`FingerprintError` for a PE that cannot be
    parsed.
    """
    pe = _parse_pe_or_raise(Path(path))
    if pe is None:
        return None
    return _export_hash_from_pe(pe)


def _u32(value: int) -> int:
    """*value* as a uint32, or raise ``ValueError`` when outside the field.

    ``struct.pack("<I", ...)`` raises ``struct.error`` (not ``ValueError``)
    on a key/comp-id/count past ``2**32 - 1`` and ``TypeError`` on a
    non-integral float from LIEF; both aborted ``fingerprint_bundle``
    instead of reading as an unhashable header.  ``try_parse_int`` rejects
    the truncating float (``1.9``) rather than inventing a comp-id.
    """
    parsed = try_parse_int(value)
    if parsed is None or not 0 <= parsed <= 0xFFFFFFFF:
        raise ValueError(f"Rich-header field out of uint32 range: {value!r}")
    return parsed


def rich_header_bytes_from_parts(key: int, entries: Iterable[tuple[int, int]]) -> bytes:
    """Canonical Rich-header bytes for *key* and ``(comp_id, count)`` *entries*.

    Layout: ``DanS`` + three zero padding dwords + one little-endian
    ``comp_id ^ key`` / ``count ^ key`` pair per entry + ``Rich`` + the key
    as a little-endian uint32.  The 12 padding bytes are canonical zeros;
    the on-disk form stores them XORed with the key and they carry no data.
    Fields outside uint32 (or non-integral) raise ``ValueError``.
    """
    key_u32 = _u32(key)
    chunks: list[bytes] = [b"DanS", b"\x00" * _RICH_PADDING]
    chunks.extend(
        struct.pack("<II", _u32(comp_id) ^ key_u32, _u32(count) ^ key_u32)
        for comp_id, count in entries
    )
    chunks.append(b"Rich")
    chunks.append(struct.pack("<I", key_u32))
    return b"".join(chunks)


def rich_header_hash_from_parts(key: int, entries: Iterable[tuple[int, int]]) -> str:
    """MD5 of :func:`rich_header_bytes_from_parts`."""
    return hashlib.md5(
        rich_header_bytes_from_parts(key, entries), usedforsecurity=False
    ).hexdigest()


def _rich_header_parts_from_dos_stub(data: bytes) -> tuple[int, list[tuple[int, int]]] | None:
    """Decode the Rich header in a DOS stub, or ``None``.

    Finds the plaintext ``Rich`` marker, reads the following uint32 as the
    XOR key, walks back dword by dword to the ``DanS ^ key`` start marker,
    then decodes the ``comp_id`` / ``count`` pairs between the padding and
    ``Rich``.
    """
    pos = data.find(b"Rich")
    while pos != -1:
        key_off = pos + 4
        if key_off + 4 <= len(data):
            key = int.from_bytes(data[key_off : key_off + 4], "little")
            dans = pos - 4
            while dans >= 0 and int.from_bytes(data[dans : dans + 4], "little") ^ key != _DANS:
                dans -= 4
            if dans >= 0:
                body = data[dans + 4 + _RICH_PADDING : pos]
                if body and len(body) % 8 == 0:
                    entries = [
                        (
                            int.from_bytes(body[i : i + 4], "little") ^ key,
                            int.from_bytes(body[i + 4 : i + 8], "little") ^ key,
                        )
                        for i in range(0, len(body), 8)
                    ]
                    return key, entries
        pos = data.find(b"Rich", pos + 1)
    return None


def rich_header_hash(path: str | Path) -> str | None:
    """MD5 of the binary's canonical Rich header, or ``None`` when absent.

    Scans the first :data:`_DOS_STUB_SCAN` bytes of the DOS stub.  Returns
    ``None`` for a missing file, a non-PE, or a binary whose linker wrote no
    Rich header.
    """
    p = Path(path)
    if not p.exists():
        return None
    try:
        with p.open("rb") as f:
            head = f.read(_DOS_STUB_SCAN)
    except OSError:
        return None
    parts = _rich_header_parts_from_dos_stub(head)
    if parts is None:
        return None
    key, entries = parts
    return rich_header_hash_from_parts(key, entries)


def _entropy_from_counts(counts: Iterable[int], total: int) -> float:
    """Entropy from byte counts via one canonical reduction for every lane.

    At most 256 counts reach here, so this reduction is never the hot part;
    the lanes differ only in how they count. Summing here with ``math.fsum``
    (the exact, correctly rounded sum of the term floats) keeps the
    bincount lanes bit-identical to the scalar/Counter lane: a NumPy
    reduction reassociates pairwise and drifted ~1 ulp from the sequential
    scalar sum, which could flip the floored 4-decimal reading at a
    boundary. Term values themselves are plain Python floats on both sides.
    """
    if total <= 0:
        return 0.0
    # Keep in-domain counts only: a negative or past-float-range count has no
    # log2 probability (dividing it raises OverflowError, so it is skipped).
    # Denominator is sum(counts), not *total*: bit-identical in production
    # (total == sum), and a mismatched total cannot read as constant data.
    valid: list[int] = []
    for count in counts:
        # try_parse_int, not int(): int(1.9) truncates a fractional count
        # to 1 and int(True) reads as one occurrence.
        n = try_parse_int(count)
        if n is not None and n > 0:
            valid.append(n)
    counted = sum(valid)
    if counted <= 0:
        return 0.0
    terms: list[float] = []
    for n in valid:
        try:
            p = n / counted
        except OverflowError:
            continue
        if not math.isfinite(p) or p <= 0.0:
            continue
        terms.append(p * math.log2(p))
    entropy = -math.fsum(terms)
    # Constant data sums to -0.0 (``-1.0 * log2(1.0)`` negated); normalise
    # so JSON/text output reads 0.0, and clamp float dust past the [0, 8]
    # domain (uniform data can sum to 8.000000000001).
    return min(8.0, max(0.0, entropy)) + 0.0


def _shannon_entropy(data: bytes | memoryview) -> float:
    """Shannon entropy of *data* in bits per byte (0.0 for empty input)."""
    total = len(data)
    if not total:
        return 0.0
    if total < 512:
        lane_counts: list[int] = [0] * 256
        for byte in data:
            lane_counts[byte] += 1
    else:
        np = numpy_module()
        if np is not None:
            if total <= _CHUNK_SIZE:
                lane_counts = np.bincount(
                    np.frombuffer(data, dtype=np.uint8), minlength=256
                ).tolist()
            else:
                # Chunk to 1 MiB: np.bincount casts uint8 -> intp (8x size),
                # so chunking stays in L2 cache and keeps temp RAM O(1).
                chunked = np.zeros(256, dtype=np.int64)
                for off in range(0, total, _CHUNK_SIZE):
                    n = min(_CHUNK_SIZE, total - off)
                    chunked += np.bincount(
                        np.frombuffer(data, dtype=np.uint8, count=n, offset=off), minlength=256
                    )
                lane_counts = chunked.tolist()
        else:
            # No numpy: one ``Counter`` pass (C-accelerated counting) instead of
            # rescanning the section 256 times, once per byte value.
            lane_counts = list(Counter(data).values())
    return _entropy_from_counts(lane_counts, total)


def _section_entropies_from_pe(pe: Any) -> list[dict[str, object]]:
    """Per-section entropy directly from an already-parsed LIEF PE."""
    from rebrew.formats.binary_loader import decode_binary_name

    image_base = try_parse_int(getattr(pe.optional_header, "imagebase", None))
    if image_base is None or image_base < 0:
        return []
    out: list[dict[str, object]] = []
    for sec in pe.sections:
        try:
            raw_entropy = float(sec.entropy)
        except OverflowError:
            # A huge int past float range is not a bits-per-byte reading.
            raw_entropy = float("nan")
        # Shannon entropy over bytes lies in [0, 8]; outside that, or
        # non-finite, the section's entropy is unmeasured, not 0.0 (a
        # constant section's true entropy). Floor to 4dp so a just-over-8
        # float excursion cannot round-trip to a plausible 8.0.
        if math.isfinite(raw_entropy) and 0.0 <= raw_entropy <= 8.0:
            entropy = floor_places(raw_entropy, 4)
        else:
            entropy = None
        va = try_parse_int(getattr(sec, "virtual_address", None))
        vsize = try_parse_int(getattr(sec, "virtual_size", None))
        raw_size = try_parse_int(getattr(sec, "sizeof_raw_data", None))
        if va is None or vsize is None or raw_size is None or va < 0 or vsize < 0 or raw_size < 0:
            continue
        out.append(
            {
                "name": decode_binary_name(sec.name).rstrip("\x00"),
                "va": image_base + va,
                "vsize": vsize,
                "raw_size": raw_size,
                "entropy": entropy,
            }
        )
    return out


def _section_entropies_from_loader(path: Path) -> list[dict[str, object]]:
    """Per-section entropy via the generic binary loader (non-PE formats)."""
    from rebrew.formats.binary_loader import load_binary

    try:
        info = load_binary(path)
        raw = info.data
    except Exception as exc:
        # A readable file LIEF did not recognize as a PE still owes an
        # explanation when the generic loader rejects it too; "no sections"
        # is the answer for a format with no sections, not for a failed read.
        log.warning("section_entropies: cannot load %s: %s", path, exc)
        return []
    raw_view = memoryview(raw)
    raw_len = len(raw)
    out: list[dict[str, object]] = []
    for name, section in info.sections.items():
        start = section.file_offset
        end = min(start + section.raw_size, raw_len)
        if 0 <= start < end:
            # Empty chunk is unmeasured, not 0.0: 0.0 is a constant section's
            # true entropy. Floor, not round: round(7.99997, 4) reports a
            # perfect 8.0 for a section one ulp short of uniform.
            entropy: float | None = floor_places(_shannon_entropy(raw_view[start:end]), 4)
        else:
            entropy = None
        out.append(
            {
                "name": name,
                "va": section.va,
                "vsize": section.size,
                "raw_size": section.raw_size,
                "entropy": entropy,
            }
        )
    return out


def section_entropies(path: str | Path) -> list[dict[str, object]]:
    """Per-section ``name`` / ``va`` / ``vsize`` / ``raw_size`` / ``entropy``.

    Entropy is Shannon entropy over the section's raw file bytes, rounded to
    4 decimals.  Sections appear in file order.  Returns ``[]`` when the
    file is missing or carries no parseable format; raises
    :class:`FingerprintError` for a PE the backend rejects, which is not
    the same answer as "this PE has no sections".
    """
    p = Path(path)
    if not p.exists():
        return []
    pe = _parse_pe_or_raise(p)
    if pe is not None:
        return _section_entropies_from_pe(pe)
    return _section_entropies_from_loader(p)


#: Probe results for :func:`_optional_backend`, keyed by module name.
#: The two shipped callers name ``tlsh``/``ppdeep`` only, but the probe is
#: generic and a long-lived ops process must not retain one entry per
#: distinct name forever: at :data:`_OPTIONAL_BACKEND_CACHE_MAX` distinct
#: names both maps clear together (a re-probe is one ``sys.modules`` /
#: ``find_spec`` check, and a cleared positive is re-imported from
#: ``sys.modules``). Positive results are otherwise immortal (an imported
#: module stays imported); a negative ``None`` is only trusted for
#: :data:`_OPTIONAL_BACKEND_NEGATIVE_TTL_S`, matching the repo's 30s
#: runtime-probe window, so a backend installed into a long-lived ops
#: process mid-session is picked up without re-probing ``find_spec`` on
#: every per-request fingerprint.
_OPTIONAL_BACKEND_CACHE: dict[str, Any] = {}
_OPTIONAL_BACKEND_CACHE_MAX = 8
_OPTIONAL_BACKEND_NEGATIVE_AT: dict[str, float] = {}
_OPTIONAL_BACKEND_NEGATIVE_TTL_S = 30.0
_OPTIONAL_BACKEND_LOCK = threading.Lock()
_OPTIONAL_BACKEND_MISSING: Any = object()


def _optional_backend(module: str) -> Any | None:
    """Import *module* when it is installed, else ``None``.

    The fuzzy-hash backends are optional; a missing one leaves its key out
    of the fingerprint bundle instead of failing the run.  The distributions
    are ``tlsh`` and ``ppdeep`` on PyPI, both imported under their own names.
    """
    # Cache the probe: find_spec walks sys.meta_path per bundle, and the
    # ops fingerprints handler calls this per request. Keyed on the live
    # sys.modules entry so a later import (or a test stub) replaces it.
    loaded = sys.modules.get(module, _OPTIONAL_BACKEND_MISSING)
    if loaded is not _OPTIONAL_BACKEND_MISSING:
        return loaded if loaded is not None else None
    # Hold the lock across the probe so concurrent per-request callers
    # (ops fingerprints handler threads) share one find_spec/import per
    # module instead of racing the check-then-store on the shared cache.
    with _OPTIONAL_BACKEND_LOCK:
        loaded = sys.modules.get(module, _OPTIONAL_BACKEND_MISSING)
        if loaded is not _OPTIONAL_BACKEND_MISSING:
            return loaded if loaded is not None else None
        cached = _OPTIONAL_BACKEND_CACHE.get(module, _OPTIONAL_BACKEND_MISSING)
        if cached is not _OPTIONAL_BACKEND_MISSING:
            if cached is not None:
                return cached
            probed_at = _OPTIONAL_BACKEND_NEGATIVE_AT.get(module)
            if (
                probed_at is not None
                and time.monotonic() - probed_at < _OPTIONAL_BACKEND_NEGATIVE_TTL_S
            ):
                return None
            _OPTIONAL_BACKEND_CACHE.pop(module, None)
            _OPTIONAL_BACKEND_NEGATIVE_AT.pop(module, None)
        try:
            if importlib.util.find_spec(module) is None:
                resolved = None
            else:
                resolved = importlib.import_module(module)
        except ImportError, ValueError:
            resolved = None
        if module not in _OPTIONAL_BACKEND_CACHE and len(_OPTIONAL_BACKEND_CACHE) >= (
            _OPTIONAL_BACKEND_CACHE_MAX
        ):
            _OPTIONAL_BACKEND_CACHE.clear()
            _OPTIONAL_BACKEND_NEGATIVE_AT.clear()
        _OPTIONAL_BACKEND_CACHE[module] = resolved
        if resolved is None:
            _OPTIONAL_BACKEND_NEGATIVE_AT[module] = time.monotonic()
        else:
            _OPTIONAL_BACKEND_NEGATIVE_AT.pop(module, None)
        return resolved


def _fuzzy_hashes(path: Path) -> dict[str, str | None]:
    """TLSH / ssdeep hashes for *path*, keyed only for importable backends.

    Each backend is fed chunk-by-chunk (``update`` when offered, else the
    whole buffer) so a large binary is never re-read whole-file on top of
    the streamed :func:`file_hashes` pass the bundle already paid for.
    """
    tlsh_mod = _optional_backend("tlsh")
    ssdeep_mod = _optional_backend("ppdeep")
    if tlsh_mod is None and ssdeep_mod is None:
        return {}
    backends = tuple(
        (key, mod) for key, mod in (("tlsh", tlsh_mod), ("ssdeep", ssdeep_mod)) if mod is not None
    )
    # Prefer each backend's streaming class when it exposes one
    # (``Updater``/``Hash`` with ``update`` + a finish method); fall back
    # to materialising the bytes only for a backend with no streaming API.
    # A mixed pair shares one chunked read: streamers are fed per chunk,
    # whole-buffer backends collect the same chunks.
    streamers: list[tuple[str, Any]] = []
    whole: list[tuple[str, Any]] = []
    for key, mod in backends:
        streamer_cls = getattr(mod, "Updater", None) or getattr(mod, "Hash", None)
        streamer = _make_streamer(streamer_cls)
        if streamer is not None:
            streamers.append((key, streamer))
        else:
            whole.append((key, mod))
    # A streamer that raises on update degrades to None for its key only;
    # feeding continues for whole-buffer backends sharing this read.
    failed: set[str] = set()
    try:
        chunks: list[bytes] = []
        with Path(path).open("rb") as f:
            while chunk := f.read(_CHUNK_SIZE):
                if whole:
                    chunks.append(chunk)
                for key, streamer in streamers:
                    if key in failed:
                        continue
                    try:
                        streamer.update(chunk)
                    except Exception as exc:
                        failed.add(key)
                        log.warning("fuzzy-hash backend %s failed: %s", key, exc)
    except OSError as exc:
        log.warning("fuzzy hashes: cannot read %s: %s", path, exc)
        return {}
    out: dict[str, str | None] = {}
    for key, streamer in streamers:
        out[key] = None if key in failed else _backend_stream_hash(streamer, key)
    if whole:
        raw = b"".join(chunks)
        for key, mod in whole:
            out[key] = _backend_hash(mod, raw)
    return out


def _make_streamer(streamer_cls: Any) -> Any | None:
    """Instantiate a streaming fuzzy-hasher, or ``None`` when unusable."""
    if streamer_cls is None:
        return None
    try:
        streamer = streamer_cls()
    except Exception as exc:
        log.warning("fuzzy-hash streamer %s failed to construct: %s", streamer_cls, exc)
        return None
    if not callable(getattr(streamer, "update", None)):
        return None
    if not any(
        callable(getattr(streamer, name, None)) for name in ("digest", "finish", "hexdigest")
    ):
        return None
    return streamer


def _hash_str(value: Any) -> str | None:
    """Backend hash as ``str``, or ``None`` when it is not text/bytes ASCII.

    ``str`` passes through; ``bytes`` (some backends return raw bytes)
    decodes ASCII, failing that ``None``. Anything else is a decline, not
    a hash: a bare ``cast`` here manufactured a ``str`` the JSON schema
    (``str | None``) would not hold.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        try:
            return value.decode("ascii")
        except UnicodeDecodeError:
            return None
    return None


def _backend_stream_hash(streamer: Any, key: str) -> str | None:
    """Finish a streaming fuzzy-hash *streamer*, degrading like ``_backend_hash``."""
    try:
        for finisher in ("digest", "finish", "hexdigest"):
            fn = getattr(streamer, finisher, None)
            if callable(fn):
                return _hash_str(fn())
        fn = getattr(streamer, "hash", None)
        if callable(fn):
            return _hash_str(fn())
        raise AttributeError("streamer has no finish method")
    except Exception as exc:
        # None is recorded as "this backend declined"; a crash looks identical
        # without this line.
        log.warning("fuzzy-hash backend %s failed: %s", key, exc)
        return None


def _backend_hash(backend: Any, data: bytes) -> str | None:
    """Run a fuzzy-hash backend's ``hash`` over *data*, or ``None``.

    TLSH rejects inputs below its minimum length, so a failure degrades the
    field to ``None`` rather than aborting the bundle.
    """
    try:
        return _hash_str(backend.hash(data))
    except Exception as exc:
        # None is recorded as "this backend declined"; a crash looks identical
        # without this line.
        log.warning("fuzzy-hash backend failed on %d bytes: %s", len(data), exc)
        return None


def _file_and_fuzzy_hashes(path: Path) -> tuple[dict[str, str], dict[str, str | None]]:
    """Stream *path* once to compute both :func:`file_hashes` and fuzzy hashes."""
    tlsh_mod = _optional_backend("tlsh")
    ssdeep_mod = _optional_backend("ppdeep")
    if tlsh_mod is None and ssdeep_mod is None:
        return file_hashes(path), {}

    backends = tuple(
        (key, mod) for key, mod in (("tlsh", tlsh_mod), ("ssdeep", ssdeep_mod)) if mod is not None
    )
    streamers: list[tuple[str, Any]] = []
    whole: list[tuple[str, Any]] = []
    for key, mod in backends:
        streamer_cls = getattr(mod, "Updater", None) or getattr(mod, "Hash", None)
        streamer = _make_streamer(streamer_cls)
        if streamer is not None:
            streamers.append((key, streamer))
        else:
            whole.append((key, mod))

    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    sha3_224 = hashlib.sha3_224()
    sha3_256 = hashlib.sha3_256()
    sha3_384 = hashlib.sha3_384()
    sha3_512 = hashlib.sha3_512()
    digests = (md5, sha1, sha256, sha512, sha3_224, sha3_256, sha3_384, sha3_512)
    crc32 = zlib.crc32
    crc = 0
    failed: set[str] = set()
    chunks: list[bytes] = []

    with path.open("rb") as f:
        while chunk := f.read(_CHUNK_SIZE):
            for digest in digests:
                digest.update(chunk)
            crc = crc32(chunk, crc)
            if whole:
                chunks.append(chunk)
            for key, streamer in streamers:
                if key in failed:
                    continue
                try:
                    streamer.update(chunk)
                except Exception as exc:
                    failed.add(key)
                    log.warning("fuzzy-hash backend %s failed: %s", key, exc)

    hashes = {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
        "sha3_224": sha3_224.hexdigest(),
        "sha3_256": sha3_256.hexdigest(),
        "sha3_384": sha3_384.hexdigest(),
        "sha3_512": sha3_512.hexdigest(),
        "crc32": f"{crc & 0xFFFFFFFF:08x}",
    }
    fuzzy: dict[str, str | None] = {}
    for key, streamer in streamers:
        fuzzy[key] = None if key in failed else _backend_stream_hash(streamer, key)
    if whole:
        raw = b"".join(chunks)
        for key, mod in whole:
            fuzzy[key] = _backend_hash(mod, raw)
    return hashes, fuzzy


def fingerprint_bundle(path: str | Path) -> dict[str, object]:
    """Fingerprint bundle for *path*.

    Carries ``md5`` / ``sha1`` / ``sha256`` / ``sha512`` plus the SHA-3 family
    and ``crc32`` (from :func:`file_hashes`), ``format`` / ``arch`` (from
    :func:`rebrew.formats.binary_loader.detect_format_and_arch`), ``size``,
    ``imphash``, ``export_hash``, ``rich_header_hash``, and
    ``section_entropies``.  The ``tlsh`` / ``ssdeep`` keys appear only when
    their backend is importable. Unavailable values are ``None``. A readable
    PE with no exports gets the SHA-256 of the empty string. A missing path
    raises :class:`FileNotFoundError`; an unparseable PE raises
    :class:`FingerprintError`.
    """
    p = Path(path)
    try:
        file_size = p.stat().st_size
    except FileNotFoundError:
        raise FileNotFoundError(f"Binary not found: {p}") from None

    # One PE parse serves format/arch, imphash, export_hash, rich_header and
    # section_entropies; detect_format_and_arch stays for non-PE formats.
    pe = _parse_pe_or_raise(p)
    if pe is not None:
        from rebrew.formats.binary_loader import pe_arch_name

        fmt, arch = "pe", pe_arch_name(pe.header.machine)
    else:
        from rebrew.formats.binary_loader import detect_format_and_arch

        try:
            fmt, arch = detect_format_and_arch(p)
        except OSError, ValueError:
            fmt, arch = None, None

    rich_hash: str | None
    if pe is not None:
        rh = getattr(pe, "rich_header", None)
        if rh is not None and rh.entries:
            try:
                rich_key = _u32(rh.key)
                rich_entries: list[tuple[int, int]] = []
                for entry in rh.entries:
                    # try_parse_int: bare int() truncates a float id/count
                    # (1.9 -> 1) and raises on None/NaN, aborting the bundle.
                    entry_id = try_parse_int(getattr(entry, "id", None))
                    build_id = try_parse_int(getattr(entry, "build_id", None))
                    count = try_parse_int(getattr(entry, "count", None))
                    if entry_id is None or build_id is None or count is None:
                        raise ValueError("Rich-header entry is not integral")
                    rich_entries.append((((entry_id & 0xFFFF) << 16) | (build_id & 0xFFFF), count))
                rich_hash = rich_header_hash_from_parts(rich_key, rich_entries)
            except TypeError, AttributeError, ValueError:
                # LIEF exposed a Rich header it cannot spell as uint32
                # fields: unhashable, like the absent-header case below.
                rich_hash = None
        else:
            rich_hash = None
    else:
        rich_hash = rich_header_hash(p)
    hashes, fuzzy = _file_and_fuzzy_hashes(p)
    bundle: dict[str, object] = {
        **hashes,
        "format": fmt,
        "arch": arch,
        "size": file_size,
        "imphash": None if pe is None else _imphash_from_pe(pe),
        "export_hash": None if pe is None else _export_hash_from_pe(pe),
        "rich_header_hash": rich_hash,
        # Reuse the PE already parsed above; for non-PE skip a second
        # PE.parse probe and go straight to the generic loader.
        "section_entropies": (
            _section_entropies_from_pe(pe) if pe is not None else _section_entropies_from_loader(p)
        ),
    }
    if fuzzy:
        bundle.update(fuzzy)
    return bundle


app = typer.Typer(
    help="Fingerprint a binary: file hashes, imphash, export hash, Rich-header hash, section entropy.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary fingerprints  # Fingerprint the project's target binary\n\n"
        "  # Fingerprint a specific binary\n"
        "  rebrew binary fingerprints original/game.exe\n\n"
        "  rebrew binary fingerprints game.exe --json  # Machine-readable bundle\n\n"
        "[bold]What it shows:[/bold]\n\n"
        "  File hashes · · · · · MD5 / SHA1 / SHA256 / SHA512 / SHA3-224/256/384/512 / CRC32\n\n"
        "  imphash · · · · · · · Mandiant import hash (DLL.API order)\n\n"
        "  export_hash · · · · · SHA-256 over the sorted ordinal:name export lines\n\n"
        "  rich_header_hash · ·  MD5 of the MSVC Rich header (toolchain stamp)\n\n"
        "  Section entropy · · · Per-section Shannon entropy over raw bytes\n\n"
        "[dim]TLSH and ssdeep are reported only when their optional backend is installed.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    binary: Path | None = typer.Argument(None, help="Binary path (default: project target)"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Fingerprint a binary: hashes, imphash, Rich-header hash, section entropy."""
    binary = resolve_binary_arg(binary, target=target, json_mode=json_output)

    try:
        bundle = fingerprint_bundle(binary)
    except FingerprintError as exc:
        error_exit(str(exc), json_mode=json_output, code=EXIT_ERROR)
    except OSError as exc:
        error_exit(f"cannot fingerprint {binary}: {exc}", json_mode=json_output, code=EXIT_ERROR)

    if json_output:
        json_print(bundle)
        return

    table = TerminalTable(
        title=f"Fingerprint: {untrusted_ident(binary.name)}", expand=False, pad_edge=False
    )
    table.add_column("Field", style="bold")
    table.add_column("Value", overflow="fold")
    for key, value in bundle.items():
        if key == "section_entropies":
            continue
        if value is None:
            rendered = "-"
        elif isinstance(value, int) and not isinstance(value, bool):
            rendered = f"{value:,}"
        else:
            rendered = str(value)
        table.add_row(key, rendered)
    console.print(table)

    raw_sections = bundle["section_entropies"]
    sections = raw_sections if isinstance(raw_sections, list) else []
    if sections:
        section_table = TerminalTable(title="Sections")
        section_table.add_column("Name")
        section_table.add_column("VA")
        section_table.add_column("VSize", justify="right")
        section_table.add_column("RawSize", justify="right")
        section_table.add_column("Entropy", justify="right")
        for section in sections:
            if not isinstance(section, dict):
                continue
            va = section.get("va")
            va_text = f"0x{va:08x}" if isinstance(va, int) else str(va)
            entropy_value = section.get("entropy")
            section_table.add_row(
                untrusted_ident(section.get("name")),
                va_text,
                str(section.get("vsize")),
                str(section.get("raw_size")),
                # Floor like the producers (``floor_places`` at 4dp) and
                # refuse non-finite rows: ``:.4f`` nearest reads 7.99997
                # as 8.0000, and NaN/inf would print verbatim.
                f"{floor_places(float(entropy_value), 4):.4f}"
                if isinstance(entropy_value, (int, float))
                and not isinstance(entropy_value, bool)
                and not (isinstance(entropy_value, float) and not math.isfinite(entropy_value))
                else "-",
            )
        console.print(section_table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
