"""LZEXE 0.90/0.91 packed-executable unpacker.

Many DOS-era executables (1990s games especially) were shipped packed with
Fabrice Bellard's LZEXE compressor: the packed file is an MZ executable
whose header CS:IP points at a small decompressor stub stored at the end of
the file.  The stub relocates the compressed payload forward in memory,
decompresses it back to the image start, applies a delta-encoded
relocation table, restores the original MZ header from a parameter block,
and finally jumps to the restored entry point.

The format is only documented by the decompressor code itself (Bellard
explicitly declined to document it: "The only way would be to disassemble
the decompressor").  The reference implementation this module is ported
from is the classic public-domain ``unlzexe.c`` (Kou / David Kirschbaum /
Alan Modra / Vesselin Bontchev / Stian Skjelstad), whose logic was
cross-verified against the stub disassembly of a real packed binary
(Commander Keen 6 demo, ``LZ91``) and validated byte-for-byte against that
implementation's output.

Packed-file layout (v0.91)::

    offset   size  contents
    0x00     0x1C  original MZ header words 0x00-0x1B (cs:ip = stub entry)
    0x1C     4     "LZ90"/"LZ91" magic (replaces header bytes 0x1C-0x1F)
    0x20     ...   compressed bitstream (decompresses to the original image)
    ...      ...   stub parameter block at CS:0000 (8 words: ip, cs, sp, ss,
                   compressed-size, size-increase, stub-size, checksum)
    ...      0x158 delta-encoded relocation table (relative to stub CS base)
    ...      ...   the decompressor stub itself

The compressed bitstream is 16-bit words read LSB-first.  ``1`` = literal
byte follows; ``0`` + ``0`` = short match (2 length bits + distance byte,
length 2..5, distance 1..255); ``0`` + ``1`` = word match (span/low byte +
length/high byte: 5 distance bits + 3 length bits, length 3..9, distance
1..8192; a zero length-code defers to a following byte: 0 = end of stream,
1 = 64KiB window re-normalization, N = length N+1).  The ``1`` marker is a
pure segment-pointer bookkeeping event; in a flat byte model it is a
no-op.  Overlapping matches copy byte-by-byte (standard growing LZ77).

The reconstructed output is a loadable MZ executable: rebuilt header
(cblp/cp/crlc/cparhdr/minalloc/maxalloc/ss/sp/ip/cs/lfarlc), the original
relocation table re-encoded as standard MZ ``(offset, segment)`` entries at
0x1C, and the decompressed image.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
lazy from itertools import chain
lazy from pathlib import Path

from rebrew.errors import RebrewError
lazy from rebrew.formats.binary_model import read_binary_capped

#: Byte-identical decompressor stubs for LZEXE v0.90 and v0.91 (from
#: unlzexe.c).  Detection reads this many bytes at the header's CS:IP entry.
SIG90 = bytes.fromhex(
    "060e1f8b0e0c008bf14e89f78cdb031e0a008ec3b40031edfdac01c5aae2fa8b"
    "160e008ac229c58ac629c539d5740cba9101b409cd21b8ff4ccd2153b8530050"
    "cb2e8b2e08008cda89e83d00107603b8001029c529c229c38eda8ec3b103d3e0"
    "89c1d1e048488bf08bf8f3a509ed75d8fc8ec28edb31f631ffba1000ad89c5d1"
    "ed4a7505ad89c5b2107303a4ebf131c9d1ed4a7505ad89c5b2107222d1ed4a75"
    "05ad89c5b210d1d1d1ed4a7505ad89c5b210d1d14141acb7ff8ad8e91300ad8b"
    "d8b103d2ef80cfe080e407740c88e14141268a01aae2faeba6ac08c074403c01"
    "740588c141ebea89"
)

SIG91 = bytes.fromhex(
    "060e1f8b0e0c008bf14e89f78cdb031e0a008ec3fdf3a453b82b0050cb2e8b2e"
    "08008cda89e83d00107603b8001029c529c229c38eda8ec3b103d3e089c1d1e0"
    "48488bf08bf8f3a509ed75d8fc8ec28edb31f631ffba1000ad89c5d1ed4a7505"
    "ad89c5b2107303a4ebf131c9d1ed4a7505ad89c5b2107222d1ed4a7505ad89c5"
    "b210d1d1d1ed4a7505ad89c5b210d1d14141acb7ff8ad8e91300ad8bd8b103d2"
    "ef80cfe080e407740c88e14141268a01aae2faeba6ac08c074343c01740588c1"
    "41ebea89fb83e70f81c70020b104d3eb8cc001d82d00028ec089f383e60fd3eb"
    "8cd801d88ed8e972"
)

_SIGLEN = len(SIG90)


class NotLzexeError(RebrewError, ValueError):
    """Raised when a file is not an LZEXE-packed MZ executable."""


@dataclass(slots=True)
class LzexeResult:
    """Result of unpacking an LZEXE-packed executable.

    ``image`` is the decompressed program image (everything after the
    reconstructed header).  ``header_words`` holds the 14 rebuilt MZ header
    words as host ``int`` values (on-disk layout is little-endian MZ, written
    by :meth:`to_bytes` via ``struct.pack_into("<…")``) so the method
    reassembles a loadable MZ executable.
    """

    version: int
    image: bytes
    header_words: list[int]
    relocs: list[tuple[int, int]] = field(default_factory=list)

    @property
    def cparhdr(self) -> int:
        """Header size in paragraphs (header word 4)."""
        return self.header_words[4]

    @property
    def ss(self) -> int:
        """Initial stack segment (header word 7)."""
        return self.header_words[7]

    @property
    def sp(self) -> int:
        """Initial stack pointer (header word 8)."""
        return self.header_words[8]

    @property
    def ip(self) -> int:
        """Initial instruction pointer (header word 0x0A)."""
        return self.header_words[0x0A]

    @property
    def cs(self) -> int:
        """Initial code segment (header word 0x0B)."""
        return self.header_words[0x0B]

    def to_bytes(self) -> bytes:
        """Assemble the unpacked file: rebuilt header + relocation table + image.

        Raises :class:`NotLzexeError` when a rebuilt header word or a
        relocation entry does not fit its 16-bit MZ field (a crafted
        table can carry more than 0xFFFF relocations), instead of leaking
        a raw ``struct.error`` the CLI's corrupt-file contract excludes.
        """
        try:
            header = bytearray(self.cparhdr * 16)
            # Only the first 14 header words are written (like unlzexe); the
            # packed file's words 14-15 ("LZ90"/"LZ91" magic) are dropped.
            struct.pack_into("<14H", header, 0, *self.header_words[:14])
            if self.relocs:
                struct.pack_into(
                    f"<{2 * len(self.relocs)}H",
                    header,
                    0x1C,
                    *chain.from_iterable(self.relocs),
                )
        except struct.error as exc:
            raise NotLzexeError(
                "corrupt LZEXE file: rebuilt MZ header or relocation does not fit a word"
            ) from exc
        return b"".join((header, self.image))


def _read_words(data: bytes, offset: int, count: int) -> list[int]:
    return list(struct.unpack_from(f"<{count}H", data, offset))


def _lzexe_version_from_parts(head: bytes, size: int, sig: bytes) -> int | None:
    """Classify LZEXE 90/91 from a header window, file size, and stub bytes.

    *head* is the first 0x40 bytes; *sig* is the stub at CS:IP (or empty when
    that range was not read). Shared by the path and in-memory classifiers so
    ``unpack_lzexe`` does not reopen a file it already holds in memory.
    """
    if len(head) < 0x40:
        return None
    ihead = _read_words(head, 0, 0x10)
    if ihead[0] not in (0x5A4D, 0x4D5A):
        return None  # not MZ/ZM
    if ihead[0x0D] != 0 or ihead[0x0C] != 0x1C:
        return None  # not the LZEXE header shape
    entry = (ihead[4] + ihead[0x0B]) * 16 + ihead[0x0A]
    # Reject a negative CS:IP (corrupt header): a bytes slice would index
    # from the end, and a path seek would leave the probe undefined.
    if entry < 0 or entry + _SIGLEN > size:
        return None
    if len(sig) < _SIGLEN:
        return None
    # The stub differs across releases (patched 0.91 adds a leading
    # ``push ax`` (0x50) and another chunk-copy loop), so match a 25-byte
    # prefix stable across variants that still splits 0.90 from 0.91 (byte
    # 0x14: 0xB4 vs 0xFD).
    if sig[0] == 0x50:
        sig = sig[1:]
    if sig[:0x19] == SIG90[:0x19]:
        return 90
    if sig[:0x19] == SIG91[:0x19]:
        return 91
    return None


def _lzexe_version_from_bytes(data: bytes) -> int | None:
    """Return the LZEXE version when *data* is a packed MZ image, else None."""
    if len(data) < 0x40:
        return None
    ihead = _read_words(data, 0, 0x10)
    entry = (ihead[4] + ihead[0x0B]) * 16 + ihead[0x0A]
    sig = data[entry : entry + _SIGLEN] if entry >= 0 else b""
    return _lzexe_version_from_parts(data[:0x40], len(data), sig)


def lzexe_version(path: str | Path) -> int | None:
    """Return the LZEXE version (90 or 91) if *path* is LZEXE-packed, else None.

    Check the MZ/ZM header for ``lfarlc == 0x1c`` and ``ovno == 0``. At CS:IP,
    skip an optional leading ``push ax`` and compare the first 25 stub bytes.
    """
    path = Path(path)
    # Read only the header and the stub the signature check needs: the entry
    # at (cparhdr + e_cs)*16 + e_ip is often deep in the file but within the
    # header-derived bound for a stub-bearing LZEXE. One open covers both
    # ranges so a version probe does not reopen the packed image. The MZ/sig
    # checks live in _lzexe_version_from_parts; here only the entry offset
    # into the file is needed to seek to the stub.
    with Path(path).open("rb") as fh:
        head = fh.read(0x40)
        size = fh.seek(0, 2)
        if len(head) < 0x40:
            return None
        ihead = _read_words(head, 0, 0x10)
        entry = (ihead[4] + ihead[0x0B]) * 16 + ihead[0x0A]
        sig = b""
        if entry >= 0 and entry + _SIGLEN <= size:
            fh.seek(entry)
            sig = fh.read(_SIGLEN)
    return _lzexe_version_from_parts(head, size, sig)


def _decompress(data: bytes, stream_off: int, *, max_out: int | None = None) -> bytes:
    """Decompress the LZEXE bitstream into the original program image.

    *max_out* caps the decompressed size.  When omitted, the cap is derived
    from the packed file length (``16 * len(data) + 64KiB``) so a corrupt
    all-literal stream cannot grow without bound.  ``unpack_lzexe`` passes
    the stub's compressed-size + size-increase paragraphs instead.
    """
    if max_out is None:
        max_out = 16 * len(data) + 0x10000
    if max_out <= 0:
        raise NotLzexeError("corrupt LZEXE stream: non-positive decompress budget")
    if not (0 <= stream_off + 2 <= len(data)):
        raise NotLzexeError(f"corrupt LZEXE stream: bitstream offset {stream_off:#x} outside file")
    try:
        return _decompress_impl(data, stream_off, max_out=max_out)
    except (struct.error, IndexError) as exc:
        # Truncated control words / literal bytes surface as struct/index
        # errors from the bit reader, map them to the public error type.
        raise NotLzexeError("corrupt LZEXE stream: truncated bitstream") from exc


def _decompress_impl(data: bytes, stream_off: int, *, max_out: int) -> bytes:
    # 16-bit LSB-first bitstream, mirrors unlzexe's ``getbit`` exactly: the
    # refill that fetches the next control word happens *while consuming the
    # 16th bit of the current word* (not lazily before the 17th), which keeps
    # the interleaving of control words and data bytes aligned with the
    # original stub.  Fully inlined to avoid per-bit Python call overhead.
    data_len = len(data)
    mv = memoryview(data)
    si = stream_off
    bp = data[si] | (data[si + 1] << 8)
    si += 2
    bits = 16
    out = bytearray()
    append = out.append
    out_extend = out.extend
    out_len = 0

    while True:
        if bp & 1:
            # Fast-path consecutive literal runs that do not cross the 16th-bit refill.
            if bits > 1 and (bp & 3) == 3:
                ones = (~bp & (bp + 1)).bit_length() - 1
                k = ones if ones < bits else bits - 1
                if out_len + k <= max_out and si + k <= data_len:
                    out_extend(mv[si : si + k])
                    si += k
                    out_len += k
                    bp >>= k
                    bits -= k
                    continue
            if bits == 1:
                bp = data[si] | (data[si + 1] << 8)
                si += 2
                bits = 16
            else:
                bp >>= 1
                bits -= 1
            if out_len >= max_out:
                raise NotLzexeError(
                    f"corrupt LZEXE stream: decompressed size exceeds {max_out:,} bytes"
                )
            append(data[si])  # literal
            out_len += 1
            si += 1
            continue

        # Fast-path match decode when the match control bits stay within current word.
        if bits > 2:
            if bp & 2:
                # Word match: bits 0, 1 consumed in one step.
                bp >>= 2
                bits -= 2
                span = data[si]
                lenb = data[si + 1]
                si += 2
                span |= ((lenb & 0xF8) << 5) | 0xE000
                length = (lenb & 0x07) + 2
                if length == 2:
                    b2 = data[si]
                    si += 1
                    if b2 == 0:
                        break
                    if b2 == 1:
                        continue
                    length = b2 + 1
            elif bits > 4:
                # Short match: all 4 bits (0, 0, hi, lo) stay in current word.
                length = (((bp & 4) >> 1) | ((bp >> 3) & 1)) + 2
                bp >>= 4
                bits -= 4
                span = data[si] | 0xFF00
                si += 1
            else:
                # Short match straddling the 16th-bit refill (bits is 3 or 4).
                bp >>= 2
                bits -= 2
                hi = bp & 1
                if bits == 1:
                    bp = data[si] | (data[si + 1] << 8)
                    si += 2
                    bits = 16
                else:
                    bp >>= 1
                    bits -= 1
                lo = bp & 1
                if bits == 1:
                    bp = data[si] | (data[si + 1] << 8)
                    si += 2
                    bits = 16
                else:
                    bp >>= 1
                    bits -= 1
                length = ((hi << 1) | lo) + 2
                span = data[si] | 0xFF00
                si += 1
        else:
            # Consume first 0 bit (bits is 1 or 2).
            if bits == 1:
                bp = data[si] | (data[si + 1] << 8)
                si += 2
                bits = 16
            else:
                bp >>= 1
                bits -= 1

            if bp & 1:
                if bits == 1:
                    bp = data[si] | (data[si + 1] << 8)
                    si += 2
                    bits = 16
                else:
                    bp >>= 1
                    bits -= 1
                span = data[si]
                lenb = data[si + 1]
                si += 2
                span |= ((lenb & 0xF8) << 5) | 0xE000
                length = (lenb & 0x07) + 2
                if length == 2:
                    b2 = data[si]
                    si += 1
                    if b2 == 0:
                        break
                    if b2 == 1:
                        continue
                    length = b2 + 1
            else:
                if bits > 3:
                    length = ((bp & 2) | ((bp >> 2) & 1)) + 2
                    bp >>= 3
                    bits -= 3
                else:
                    if bits == 1:
                        bp = data[si] | (data[si + 1] << 8)
                        si += 2
                        bits = 16
                    else:
                        bp >>= 1
                        bits -= 1
                    hi = bp & 1
                    if bits == 1:
                        bp = data[si] | (data[si + 1] << 8)
                        si += 2
                        bits = 16
                    else:
                        bp >>= 1
                        bits -= 1
                    lo = bp & 1
                    if bits == 1:
                        bp = data[si] | (data[si + 1] << 8)
                        si += 2
                        bits = 16
                    else:
                        bp >>= 1
                        bits -= 1
                    length = ((hi << 1) | lo) + 2
                span = data[si] | 0xFF00
                si += 1

        dist = 0x10000 - span
        if dist > out_len:
            raise NotLzexeError(
                f"corrupt LZEXE stream: match distance {dist} exceeds "
                f"{out_len} bytes of output at position {out_len}"
            )
        if out_len + length > max_out:
            raise NotLzexeError(
                f"corrupt LZEXE stream: decompressed size exceeds {max_out:,} bytes"
            )
        start = out_len - dist
        if dist >= length:
            out_extend(out[start : start + length])
        elif dist == 1:
            out_extend(bytes((out[start],)) * length)
        else:
            # Overlapping copy: repeat the dist-byte period without extra bytes() copy.
            full = length // dist
            rem = length - full * dist
            pattern = out[start : start + dist]
            out_extend(pattern * full)
            if rem:
                out_extend(pattern[:rem])
        out_len += length
    return bytes(out)


def _reloc_table91(data: bytes, offset: int) -> tuple[list[tuple[int, int]], int]:
    """Decode the v0.91 delta relocation table into MZ (offset, segment) pairs.

    Returns the entries and the file offset just past the table.  The delta
    stream: a nonzero byte advances the linear offset by its value (with
    segment stepping every 16 bytes); a zero byte is followed by a word:
    0 advances the segment by 0xFFF, 1 terminates the table.
    """
    relocs: list[tuple[int, int]] = []
    relocs_append = relocs.append
    rel_off = 0
    rel_seg = 0
    si = offset
    n = len(data)
    data_find = data.find
    mv = memoryview(data)
    terminated = False
    while si < n:
        zero = data_find(0, si)
        end_run = n if zero < 0 else zero
        if end_run > si:
            for span in mv[si:end_run]:
                rel_off += span
                rel_seg += rel_off >> 4
                rel_off &= 0x0F
                relocs_append((rel_off, rel_seg))
        if zero < 0:
            break
        si = zero + 1
        if si + 2 > n:
            break
        word = data[si] | (data[si + 1] << 8)
        si += 2
        if word == 0:
            rel_seg += 0x0FFF
            continue
        if word == 1:
            terminated = True
            break
        rel_off += word  # a zero byte is followed by a WORD delta (full width)
        rel_seg += rel_off >> 4
        rel_off &= 0x0F
        relocs_append((rel_off, rel_seg))
    if not terminated:
        raise NotLzexeError("corrupt LZEXE file: relocation table truncated (no terminator)")
    return relocs, si


def _reloc_table90(data: bytes, offset: int) -> tuple[list[tuple[int, int]], int]:
    """Decode the v0.90 relocation table: words of offset counts per 0x1000-seg."""
    relocs: list[tuple[int, int]] = []
    relocs_extend = relocs.extend
    rel_seg = 0
    si = offset
    n = len(data)
    while rel_seg != 0x10000 and si + 2 <= n:
        count = data[si] | (data[si + 1] << 8)
        si += 2
        if count:
            end_group = si + 2 * count
            if end_group > n:
                raise NotLzexeError(
                    "corrupt LZEXE file: relocation table truncated (no terminator)"
                )
            offsets = struct.unpack_from(f"<{count}H", data, si)
            si = end_group
            relocs_extend((rel_off, rel_seg) for rel_off in offsets)
        rel_seg += 0x1000
    if rel_seg != 0x10000:
        # The v0.90 table walks 16 segment groups (0x1000 steps); reaching
        # EOF before the last group means truncation, not a clean end.
        raise NotLzexeError("corrupt LZEXE file: relocation table truncated (no terminator)")
    return relocs, si


def unpack_lzexe(path: str | Path) -> LzexeResult:
    """Unpack an LZEXE 0.90/0.91 executable, returning the rebuilt file parts.

    Raises :class:`NotLzexeError` when *path* is not an LZEXE-packed MZ.
    """
    path = Path(path)
    try:
        data = read_binary_capped(path, what="LZEXE")
    except ValueError as exc:
        raise NotLzexeError(str(exc)) from exc
    if len(data) < 0x40:
        raise NotLzexeError(f"not an LZEXE file (too small): {path}")
    # Classify from the bytes already in memory: lzexe_version(path) would
    # reopen the packed image (header + stub) after this full read.
    version = _lzexe_version_from_bytes(data)
    if version is None:
        raise NotLzexeError(f"not an LZEXE file (no LZ90/LZ91 stub): {path}")

    try:
        return _unpack_impl(data, version)
    except (struct.error, IndexError) as exc:
        # A corrupted-but-stub-intact file can carry header-derived offsets
        # beyond EOF or negative, surface a clean error, not a traceback.
        raise NotLzexeError(f"corrupt LZEXE file (bad header geometry): {path}") from exc


def _unpack_impl(data: bytes, version: int) -> LzexeResult:
    ihead = _read_words(data, 0, 0x10)
    ohead = list(ihead)

    # Stub parameter block at CS:0000: ip, cs, sp, ss, compressed-size,
    # size-increase, stub-size, checksum.
    fpos = (ihead[0x0B] + ihead[4]) * 16
    if not (0 <= fpos <= len(data) - 16):
        raise NotLzexeError(f"corrupt LZEXE file: stub parameter block at {fpos:#x} outside file")
    inf = _read_words(data, fpos, 8)
    ohead[0x0A] = inf[0]  # IP
    ohead[0x0B] = inf[1]  # CS
    ohead[0x08] = inf[2]  # SP
    ohead[0x07] = inf[3]  # SS
    ohead[0x0C] = 0x1C  # lfarlc: relocation table at 0x1C

    if version == 90:
        relocs, _end = _reloc_table90(data, fpos + 0x19D)
    else:
        relocs, _end = _reloc_table91(data, fpos + 0x158)
    ohead[3] = len(relocs)  # crlc

    # cparhdr: the relocation table (written at 0x1C, 4 bytes per entry)
    # rounded up to a 512-byte boundary, expressed in paragraphs.
    end = 0x1C + 4 * len(relocs)
    cparhdr = ((end + 0x1FF) & ~0x1FF) >> 4
    ohead[4] = cparhdr

    # Decompress the image.  Budget = compressed paras + size-increase paras
    # (the stub's own expansion estimate) plus one 64KiB window cushion.
    stream_off = (ihead[0x0B] - inf[4] + ihead[4]) * 16
    if not (0 <= stream_off < len(data)):
        raise NotLzexeError(
            f"corrupt LZEXE file: compressed stream at {stream_off:#x} outside file"
        )
    max_out = (inf[4] + inf[5]) * 16 + 0x10000
    image = _decompress(data, stream_off, max_out=max_out)
    loadsize = len(image)

    # Rebuild minalloc/maxalloc/cblp/cp with the same 16-bit WORD arithmetic
    # as unlzexe so even small packed allocation values fit the output fields.
    if ihead[6] != 0:
        ohead[5] = (ohead[5] - (inf[5] + ((inf[6] + 15) >> 4) + 9)) & 0xFFFF
        if ihead[6] != 0xFFFF:
            ohead[6] = (ohead[6] - (ihead[5] - ohead[5])) & 0xFFFF
    ohead[1] = (loadsize + (cparhdr << 4)) & 0x1FF  # cblp
    ohead[2] = (loadsize + (cparhdr << 4) + 0x1FF) >> 9  # cp

    return LzexeResult(version=version, image=image, header_words=ohead, relocs=relocs)
