"""Relocation-normalized cross-target twin syncing and signature pack scanning.

Provides three CLI commands sharing an architecture-aware relocation normalizer:
- ``rebrew sync-twins --from <targetA> --to <targetB>``: find 1:1 exact/reloc
  function twins across targets and optionally record them in ``targetB``'s
  ``rebrew-functions.toml``.
- ``rebrew sig-build``: build a compact JSON signature pack of
  relocation-normalized function hashes from static archives (``.a``) or
  object files (``.o``).
- ``rebrew sig-scan``: scan a target binary (including stripped binaries)
  against one or more signature packs to identify and tag ``LIBRARY`` VAs.
"""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.catalog import cached_function_list
lazy from rebrew.config import ProjectConfig
lazy from rebrew.formats.binary_loader import decode_binary_name, extract_raw_bytes, load_binary
lazy from rebrew.matcher.parsers import parse_obj_symbol_and_relocs
lazy from rebrew.metadata.functions import load_metadata, update_statuses_batch
lazy from rebrew.status_style import STATUS_COLORS
lazy from rebrew.utils import TerminalTable, byte_size, counted, untrusted_ident

SIGPACK_FORMAT = "rebrew-sigpack-v1"
_AR_MAGIC = b"!<arch>\n"
_OBJ_MAGICS = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\x4c\x01", b"\x64\x86")
_ARM_MAPPING_SYM_RE = re.compile(r"^\$[atdx](\.|$)")

sync_twins_app = typer.Typer(
    help="Find functions with the same code in two targets of this project.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew sync-twins --from mainboard --to eboard --dry-run\n\n"
        "  rebrew sync-twins --from mainboard --to eboard --json\n\n"
        "  rebrew sync-twins --from mainboard --to eboard --apply\n"
    ),
)

sig_build_app = typer.Typer(
    help="Build a JSON signature pack of relocation-normalized hashes from archives.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew sig-build --archive libc_nano.a --output libc_nano.sig.json\n\n"
        "  rebrew sig-build -a libc_nano.a -a libgcc.a -o mcu.sig.json --json\n"
    ),
)

sig_scan_app = typer.Typer(
    help="Scan a target binary against signature packs to identify LIBRARY functions.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew sig-scan --pack libc_nano.sig.json --dry-run\n\n"
        "  rebrew sig-scan --pack libc_nano.sig.json --apply --json\n"
    ),
)


@dataclass(frozen=True, slots=True)
class BinaryFunction:
    """A function extracted from a target binary."""

    va: int
    size: int
    name: str
    raw_bytes: bytes
    kind: str = ""
    file: str = ""
    symbol: str = ""
    note: str = ""
    status: str = ""


@dataclass(frozen=True, slots=True)
class TwinMatch:
    """A 1:1 twin match between a function in ``targetA`` and ``targetB``."""

    from_va: int
    to_va: int
    size: int
    name: str
    match_kind: str  # "EXACT" or "RELOC"
    from_status: str
    kind: str
    file: str
    symbol: str
    note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize twin match for JSON output."""
        return {
            "from_va": f"0x{self.from_va:08X}",
            "to_va": f"0x{self.to_va:08X}",
            "size": self.size,
            "name": self.name,
            "match_kind": self.match_kind,
            "from_status": self.from_status,
            "kind": self.kind,
            "file": self.file,
            "symbol": self.symbol,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class SigScanMatch:
    """A target binary function matched against a signature pack entry."""

    va: int
    size: int
    symbol: str
    target_name: str
    status: str  # "EXACT" or "RELOC"
    library: str
    member: str
    norm_hash: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize signature scan match for JSON output."""
        return {
            "va": f"0x{self.va:08X}",
            "size": self.size,
            "symbol": self.symbol,
            "target_name": self.target_name,
            "status": self.status,
            "library": self.library,
            "member": self.member,
            "hash": self.norm_hash,
        }


# ---------------------------------------------------------------------------
# Architecture-specific relocation normalizer
# ---------------------------------------------------------------------------


def _normalize_thumb2(code: bytes) -> bytes:
    """Normalize ARM Thumb / Thumb-2 PC-relative branches (BL/BLX/B.W) and literal loads."""
    buf = bytearray(code)
    n = len(buf)
    pool_offsets: set[int] = set()
    i = 0
    while i + 2 <= n:
        if i in pool_offsets:
            i += 2
            continue
        hw1 = buf[i] | (buf[i + 1] << 8)
        top5 = hw1 & 0xF800
        if top5 in (0xE800, 0xF000, 0xF800) and i + 4 <= n:
            hw2 = buf[i + 2] | (buf[i + 3] << 8)
            if top5 == 0xF000:
                # 32-bit BL (hw2 & 0xD000 == 0xD000), BLX (0xC000), B.W (0x9000).
                op2 = hw2 & 0xD000
                if op2 in (0xD000, 0x9000):
                    m1 = hw1 & 0xF800
                    m2 = hw2 & 0xD000
                    buf[i] = m1 & 0xFF
                    buf[i + 1] = (m1 >> 8) & 0xFF
                    buf[i + 2] = m2 & 0xFF
                    buf[i + 3] = (m2 >> 8) & 0xFF
                elif (hw2 & 0xD001) == 0xC000:
                    m1 = hw1 & 0xF800
                    m2 = hw2 & 0xD001
                    buf[i] = m1 & 0xFF
                    buf[i + 1] = (m1 >> 8) & 0xFF
                    buf[i + 2] = m2 & 0xFF
                    buf[i + 3] = (m2 >> 8) & 0xFF
            elif (hw1 & 0xFF7F) == 0xF85F:
                # LDR.W Rt, [PC, #+/-imm12]
                add = bool(hw1 & 0x0080)
                imm12 = hw2 & 0x0FFF
                base = (i + 4) & ~3
                pool = base + imm12 if add else base - imm12
                if pool >= 0 and pool + 4 <= n:
                    pool_offsets.update((pool, pool + 2))
            elif (hw1 & 0xFF7F) in (0xED1F, 0xED9F):
                # VLDR Sd/Dd, [PC, #+/-imm8*4]
                add = bool(hw1 & 0x0080)
                imm8 = (hw2 & 0x00FF) << 2
                base = (i + 4) & ~3
                pool = base + imm8 if add else base - imm8
                if pool >= 0 and pool + 4 <= n:
                    pool_offsets.update((pool, pool + 2))
            i += 4
            continue

        # 16-bit Thumb LDR Rt, [PC, #imm8*4] (encoding: 01001 Rt[2:0] imm8[7:0])
        if (hw1 & 0xF800) == 0x4800:
            imm8 = (hw1 & 0x00FF) << 2
            pool = ((i + 4) & ~3) + imm8
            if pool >= 0 and pool + 4 <= n:
                pool_offsets.update((pool, pool + 2))
        i += 2

    for off in pool_offsets:
        if off + 2 <= n:
            buf[off] = 0
            buf[off + 1] = 0
    return bytes(buf)


def _normalize_arm32(code: bytes) -> bytes:
    """Normalize ARM32 PC-relative BL/B/BLX branches and PC-relative LDR literal pools."""
    buf = bytearray(code)
    n = len(buf)
    pool_words: set[int] = set()
    i = 0
    while i + 4 <= n:
        if i in pool_words:
            i += 4
            continue
        w = int.from_bytes(buf[i : i + 4], "little")
        # B / BL (bits 27:25 == 101) or unconditional BLX imm (bits 31:25 == 1111101)
        if (w & 0x0E000000) == 0x0A000000 or (w & 0xFE000000) == 0xFA000000:
            masked = w & 0xFF000000
            buf[i : i + 4] = masked.to_bytes(4, "little")
        elif (w & 0x0F7F0000) in (0x051F0000, 0x059F0000):
            # LDR Rt, [PC, #+/-imm12]
            add = bool(w & 0x00800000)
            imm12 = w & 0x0FFF
            pool = (i + 8) + imm12 if add else (i + 8) - imm12
            if pool >= 0 and pool + 4 <= n:
                pool_words.add(pool)
        i += 4

    for off in pool_words:
        buf[off : off + 4] = b"\x00\x00\x00\x00"
    return bytes(buf)


def _normalize_x86(code: bytes, *, bits: int = 32) -> bytes:
    """Normalize x86/x86-64 PC-relative CALL/JMP/Jcc rel32 displacements."""
    buf = bytearray(code)
    n = len(buf)
    try:
        import capstone

        mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        md = capstone.Cs(capstone.CS_ARCH_X86, mode)
        for insn in md.disasm(code, 0):
            off = int(insn.address)
            size = int(insn.size)
            if size >= 5 and buf[off] in (0xE8, 0xE9):
                # CALL rel32 / JMP rel32
                buf[off + 1 : off + 5] = b"\x00\x00\x00\x00"
            elif size >= 6 and buf[off] == 0x0F and 0x80 <= buf[off + 1] <= 0x8F:
                # Jcc rel32
                buf[off + 2 : off + 6] = b"\x00\x00\x00\x00"
        return bytes(buf)
    except Exception:
        # Fallback scanner if capstone is unavailable.
        i = 0
        while i < n:
            if buf[i] in (0xE8, 0xE9) and i + 5 <= n:
                buf[i + 1 : i + 5] = b"\x00\x00\x00\x00"
                i += 5
            elif buf[i] == 0x0F and i + 6 <= n and 0x80 <= buf[i + 1] <= 0x8F:
                buf[i + 2 : i + 6] = b"\x00\x00\x00\x00"
                i += 6
            else:
                i += 1
        return bytes(buf)


def normalize_function_bytes(code: bytes, arch: str) -> bytes:
    """Return relocation-normalized bytes for *code* under *arch*.

    Supports ARM Thumb-2 (``arm32-thumb`` / ``thumb`` / ``thumb2``), ARM32
    (``arm32`` / ``arm``), and x86/x86-64 (``x86`` / ``x86_32`` / ``x86_64``).
    Unknown architectures return *code* unchanged.
    """
    norm_arch = (arch or "").strip().lower()
    if "thumb" in norm_arch:
        return _normalize_thumb2(code)
    if norm_arch in ("arm", "arm32", "armv7", "armel", "armhf"):
        return _normalize_arm32(code)
    if norm_arch in ("x86_64", "amd64", "x64"):
        return _normalize_x86(code, bits=64)
    if norm_arch in ("x86", "x86_32", "i386", "i686", "ia32"):
        return _normalize_x86(code, bits=32)
    return code


def normalized_hash(code: bytes, arch: str) -> str:
    """Return hex SHA-256 digest of relocation-normalized *code*."""
    return hashlib.sha256(normalize_function_bytes(code, arch)).hexdigest()


# ---------------------------------------------------------------------------
# Binary and archive helpers
# ---------------------------------------------------------------------------


def _build_byte_reader(binary_path: Path) -> Any:
    info = load_binary(binary_path)
    raw = binary_path.read_bytes()
    sections = [
        (sec.va, sec.va + sec.raw_size, sec.file_offset)
        for sec in info.sections.values()
        if sec.raw_size > 0
    ]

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


def load_binary_functions(
    cfg: ProjectConfig,
    *,
    verified_only: bool = False,
) -> list[BinaryFunction]:
    """Load functions for *cfg* from ``rebrew-functions.toml``, inventory, and ELF ``.symtab``."""
    from rebrew.formats.binary_loader import lief

    bin_path = cfg.target_binary
    if not bin_path.exists():
        raise FileNotFoundError(f"Target binary not found: {bin_path}")

    read_bytes = _build_byte_reader(bin_path)
    meta = load_metadata(cfg.metadata_dir, deepcopy=False)
    by_va: dict[int, dict[str, Any]] = {}

    for (mod, va), entry in meta.items():
        if mod != cfg.module:
            continue
        size = int(entry.get("size", 0) or 0)
        if va <= 0 or size <= 0:
            continue
        status = str(entry.get("status", "") or "")
        if verified_only and status not in ("EXACT", "RELOC") and not entry.get("file"):
            continue
        by_va[va] = {
            "size": size,
            "name": str(entry.get("name") or entry.get("symbol") or f"fcn_{va:08x}"),
            "kind": str(entry.get("kind", "") or "FUNCTION"),
            "file": str(entry.get("file", "") or ""),
            "symbol": str(entry.get("symbol", "") or ""),
            "note": str(entry.get("note", "") or ""),
            "status": status,
        }

    if not verified_only:
        for fn in cached_function_list(cfg) or []:
            va = int(fn.get("va", 0))
            size = int(fn.get("size", 0))
            name = str(fn.get("name", "") or f"fcn_{va:08x}")
            if va > 0 and size > 0 and va not in by_va:
                by_va[va] = {
                    "size": size,
                    "name": name,
                    "kind": "FUNCTION",
                    "file": "",
                    "symbol": "",
                    "note": "",
                    "status": "",
                }

        if bin_path.read_bytes()[:4] == b"\x7fELF":
            elf = lief.ELF.parse(str(bin_path))
            if elf is not None:
                is_arm = elf.header.machine_type == lief.ELF.ARCH.ARM
                for sym in elf.symtab_symbols:
                    if sym.type != lief.ELF.Symbol.TYPE.FUNC or sym.size <= 0 or sym.value == 0:
                        continue
                    va = int(sym.value) & ~1 if is_arm else int(sym.value)
                    if va not in by_va:
                        by_va[va] = {
                            "size": int(sym.size),
                            "name": sym.name or f"fcn_{va:08x}",
                            "kind": "FUNCTION",
                            "file": "",
                            "symbol": sym.name or "",
                            "note": "",
                            "status": "",
                        }

    funcs: list[BinaryFunction] = []
    for va, info in sorted(by_va.items()):
        code = read_bytes(va, info["size"])
        if len(code) == info["size"]:
            funcs.append(
                BinaryFunction(
                    va=va,
                    size=info["size"],
                    name=info["name"],
                    raw_bytes=code,
                    kind=info["kind"],
                    file=info["file"],
                    symbol=info["symbol"],
                    note=info["note"],
                    status=info["status"],
                )
            )
    return funcs


def _extract_ar_members(archive_path: Path, dest_dir: Path) -> list[Path]:
    """Extract object members from a Unix ``ar`` archive (or return standalone ``.o``)."""
    path = Path(archive_path)
    if not path.is_file():
        raise FileNotFoundError(f"Archive or object not found: {path}")
    data = path.read_bytes()
    if not data.startswith(_AR_MAGIC):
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
        member_size = int(header[48:58].decode("ascii", errors="replace").strip())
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

        if not body or not (
            member_name.endswith((".o", ".obj"))
            or any(body.startswith(magic) for magic in _OBJ_MAGICS)
        ):
            continue
        safe_base = re.sub(r"[^A-Za-z0-9._-]", "_", Path(member_name).name or f"member_{idx}.o")
        out_path = dest_dir / f"{idx:04d}_{safe_base}"
        out_path.write_bytes(body)
        extracted.append(out_path)
        idx += 1

    return extracted


def _list_obj_functions(obj_path: Path) -> list[str]:
    from rebrew.formats.binary_loader import lief

    if obj_path.read_bytes()[:4] != b"\x7fELF":
        binary = lief.parse(str(obj_path))
        if binary is None:
            return []
        return [
            s.name
            for s in getattr(binary, "symbols", [])
            if getattr(s, "name", "") and not s.name.startswith(".")
        ]

    elf = lief.ELF.parse(str(obj_path))
    if elf is None:
        return []
    exec_flag = int(lief.ELF.Section.FLAGS.EXECINSTR)
    seen: set[str] = set()
    names: list[str] = []
    for sym in elf.symtab_symbols:
        name = decode_binary_name(sym.name) or ""
        if not name or name in seen or _ARM_MAPPING_SYM_RE.match(name) or name.startswith(".L"):
            continue
        if sym.shndx == 0 or sym.section is None or not (int(sym.section.flags) & exec_flag):
            continue
        if sym.type not in (lief.ELF.Symbol.TYPE.FUNC, lief.ELF.Symbol.TYPE.NOTYPE):
            continue
        if sym.size == 0 and sym.type != lief.ELF.Symbol.TYPE.FUNC:
            continue
        seen.add(name)
        names.append(name)
    return names


# ---------------------------------------------------------------------------
# Twin matching & Signature pack core logic
# ---------------------------------------------------------------------------


def find_twins(
    from_funcs: list[BinaryFunction],
    to_funcs: list[BinaryFunction],
    *,
    arch: str,
    min_size: int = 12,
) -> list[TwinMatch]:
    """Find unique 1:1 exact and relocation-normalized twins between *from_funcs* and *to_funcs*."""
    from_elig = [f for f in from_funcs if f.size >= min_size]
    to_elig = [f for f in to_funcs if f.size >= min_size]

    # Pass 1: exact raw byte 1:1 matches.
    from_raw: dict[bytes, list[BinaryFunction]] = {}
    to_raw: dict[bytes, list[BinaryFunction]] = {}
    for f in from_elig:
        from_raw.setdefault(f.raw_bytes, []).append(f)
    for f in to_elig:
        to_raw.setdefault(f.raw_bytes, []).append(f)

    twins: list[TwinMatch] = []
    matched_from: set[int] = set()
    matched_to: set[int] = set()

    for raw, f_list in from_raw.items():
        t_list = to_raw.get(raw)
        if t_list is not None and len(f_list) == 1 and len(t_list) == 1:
            fa, fb = f_list[0], t_list[0]
            matched_from.add(fa.va)
            matched_to.add(fb.va)
            twins.append(
                TwinMatch(
                    from_va=fa.va,
                    to_va=fb.va,
                    size=fa.size,
                    name=fa.name,
                    match_kind="EXACT",
                    from_status=fa.status,
                    kind=fa.kind,
                    file=fa.file,
                    symbol=fa.symbol or fa.name,
                    note=fa.note,
                )
            )

    # Pass 2: relocation-normalized 1:1 matches among remaining functions.
    from_norm: dict[tuple[int, str], list[BinaryFunction]] = {}
    to_norm: dict[tuple[int, str], list[BinaryFunction]] = {}
    for f in from_elig:
        if f.va not in matched_from:
            from_norm.setdefault((f.size, normalized_hash(f.raw_bytes, arch)), []).append(f)
    for f in to_elig:
        if f.va not in matched_to:
            to_norm.setdefault((f.size, normalized_hash(f.raw_bytes, arch)), []).append(f)

    for key, f_list in from_norm.items():
        t_list = to_norm.get(key)
        if t_list is not None and len(f_list) == 1 and len(t_list) == 1:
            fa, fb = f_list[0], t_list[0]
            twins.append(
                TwinMatch(
                    from_va=fa.va,
                    to_va=fb.va,
                    size=fa.size,
                    name=fa.name,
                    match_kind="RELOC",
                    from_status=fa.status,
                    kind=fa.kind,
                    file=fa.file,
                    symbol=fa.symbol or fa.name,
                    note=fa.note,
                )
            )

    return sorted(twins, key=lambda t: t.to_va)


def apply_twin_matches(
    cfg_to: ProjectConfig,
    twins: list[TwinMatch],
) -> tuple[int, int]:
    """Write twin metadata entries into *cfg_to*'s ``rebrew-functions.toml`` without clobbering."""
    existing = load_metadata(cfg_to.metadata_dir, deepcopy=False)
    module = cfg_to.module
    updates: list[dict[str, Any]] = []
    skipped = 0

    for t in twins:
        row = existing.get((module, t.to_va), {})
        if row and (row.get("file") or row.get("status") in ("EXACT", "RELOC")):
            skipped += 1
            continue
        fields: dict[str, Any] = {"size": t.size}
        if t.note:
            fields["note"] = t.note
        identity: dict[str, Any] = {
            "name": t.name,
            "kind": t.kind or "FUNCTION",
            "symbol": t.symbol or t.name,
        }
        if t.file:
            identity["file"] = t.file
        updates.append(
            {
                "module": module,
                "va": t.to_va,
                "new_status": t.match_kind,
                "updated_by": "cross-import",
                "fields": fields,
                "identity": identity,
                "overwrite_name": False,
            }
        )

    if not updates:
        return 0, skipped
    applied = update_statuses_batch(cfg_to.metadata_dir, updates)
    return applied, skipped


def build_signature_pack(
    archives: list[Path],
    *,
    arch: str,
    library: str = "",
    min_size: int = 12,
) -> dict[str, Any]:
    """Build a JSON-serializable signature pack from `.a`/`.o` files."""
    by_key: dict[tuple[int, str], list[dict[str, Any]]] = {}

    with tempfile.TemporaryDirectory(prefix="rebrew-sig-build-") as tmp:
        tmp_path = Path(tmp)
        for idx, archive in enumerate(archives):
            members = _extract_ar_members(archive, tmp_path / f"ar_{idx}")
            for obj_path in members:
                for sym in _list_obj_functions(obj_path):
                    code, relocs, records = parse_obj_symbol_and_relocs(obj_path, sym)
                    if not code or len(code) < min_size:
                        continue
                    reloc_n = len(relocs) if relocs else len(records)
                    if len(code) - 4 * reloc_n < min_size:
                        continue
                    nhash = normalized_hash(code, arch)
                    rhash = hashlib.sha256(code).hexdigest()
                    entry = {
                        "hash": nhash,
                        "raw_hash": rhash,
                        "size": len(code),
                        "symbol": sym,
                        "member": obj_path.name,
                    }
                    by_key.setdefault((len(code), nhash), []).append(entry)

    # Retain only unique (size, hash) entries to avoid ambiguous collisions.
    entries: list[dict[str, Any]] = []
    collisions = 0
    for group in by_key.values():
        unique_syms = {e["symbol"] for e in group}
        if len(unique_syms) == 1:
            entries.append(group[0])
        else:
            collisions += 1

    entries.sort(key=lambda e: (e["symbol"], e["size"]))
    return {
        "format": SIGPACK_FORMAT,
        "library": library or (archives[0].stem if archives else ""),
        "arch": arch,
        "min_size": min_size,
        "entry_count": len(entries),
        "collisions_dropped": collisions,
        "entries": entries,
    }


def scan_with_signature_packs(
    target_funcs: list[BinaryFunction],
    packs: list[dict[str, Any]],
    *,
    arch: str,
) -> list[SigScanMatch]:
    """Scan *target_funcs* against loaded signature *packs*."""
    index: dict[tuple[int, str], tuple[str, dict[str, Any]]] = {}
    ambiguous: set[tuple[int, str]] = set()

    for pack in packs:
        lib_name = str(pack.get("library", "") or "")
        for entry in pack.get("entries", []):
            key = (int(entry["size"]), str(entry["hash"]))
            if key in index and index[key][1]["symbol"] != entry["symbol"]:
                ambiguous.add(key)
            else:
                index[key] = (lib_name, entry)

    for key in ambiguous:
        index.pop(key, None)

    matches: list[SigScanMatch] = []
    for tf in target_funcs:
        nhash = normalized_hash(tf.raw_bytes, arch)
        hit = index.get((tf.size, nhash))
        if hit is None:
            continue
        lib_name, entry = hit
        rhash = hashlib.sha256(tf.raw_bytes).hexdigest()
        status = "EXACT" if rhash == entry.get("raw_hash") else "RELOC"
        matches.append(
            SigScanMatch(
                va=tf.va,
                size=tf.size,
                symbol=str(entry["symbol"]),
                target_name=tf.name,
                status=status,
                library=lib_name,
                member=str(entry.get("member", "")),
                norm_hash=nhash,
            )
        )

    return sorted(matches, key=lambda m: m.va)


def apply_sig_scan_matches(
    cfg: ProjectConfig,
    matches: list[SigScanMatch],
) -> tuple[int, int]:
    """Tag signature-scanned ``LIBRARY`` VAs in ``rebrew-functions.toml`` without clobbering."""
    existing = load_metadata(cfg.metadata_dir, deepcopy=False)
    module = cfg.module
    updates: list[dict[str, Any]] = []
    skipped = 0

    for m in matches:
        row = existing.get((module, m.va), {})
        if row and (row.get("file") or row.get("status") in ("EXACT", "RELOC")):
            skipped += 1
            continue
        fields: dict[str, Any] = {"size": m.size}
        if m.library:
            fields["note"] = m.library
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
        return 0, skipped
    applied = update_statuses_batch(cfg.metadata_dir, updates)
    return applied, skipped


# ---------------------------------------------------------------------------
# CLI callbacks
# ---------------------------------------------------------------------------


@sync_twins_app.callback(invoke_without_command=True)
def sync_twins_main(
    from_target: Annotated[
        str,
        typer.Option("--from", help="Source target name containing verified/anchored functions."),
    ],
    to_target: Annotated[
        str,
        typer.Option("--to", help="Destination target name to locate 1:1 twins in."),
    ],
    min_size: Annotated[
        int,
        typer.Option("--min-size", help="Minimum function byte size to consider.", min=4),
    ] = 12,
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Write twin matches into destination rebrew-functions.toml."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview changes without writing"),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output results as JSON"),
    ] = False,
) -> None:
    """Find functions with the same code in two targets of this project."""
    if apply and dry_run:
        error_exit("--apply and --dry-run are mutually exclusive.", json_mode=json_output)

    cfg_from = require_config(target=from_target, json_mode=json_output)
    cfg_to = require_config(target=to_target, json_mode=json_output)

    try:
        from_funcs = load_binary_functions(cfg_from, verified_only=True)
        to_funcs = load_binary_functions(cfg_to, verified_only=False)
    except (FileNotFoundError, OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)

    arch = getattr(cfg_from, "arch", "") or getattr(cfg_to, "arch", "") or "arm32-thumb"
    twins = find_twins(from_funcs, to_funcs, arch=arch, min_size=min_size)

    applied = 0
    skipped_existing = 0
    if apply and not dry_run:
        applied, skipped_existing = apply_twin_matches(cfg_to, twins)

    exact_count = sum(1 for t in twins if t.match_kind == "EXACT")
    reloc_count = len(twins) - exact_count
    total_bytes = sum(t.size for t in twins)

    if json_output:
        json_print(
            {
                "from_target": cfg_from.module,
                "to_target": cfg_to.module,
                "arch": arch,
                "from_functions": len(from_funcs),
                "to_functions": len(to_funcs),
                "twins": len(twins),
                "exact": exact_count,
                "reloc": reloc_count,
                "matched_bytes": total_bytes,
                "applied": applied,
                "skipped_existing": skipped_existing,
                "dry_run": dry_run or not apply,
                "matches": [t.to_dict() for t in twins],
            }
        )
        return

    console.print(
        f"{counted(len(twins), 'function')} of {cfg_from.module} found in {cfg_to.module} ({arch}), "
        f"{byte_size(total_bytes)}: {exact_count} EXACT, {reloc_count} RELOC"
    )
    if apply and not dry_run:
        console.print(
            f"Recorded {counted(applied, 'twin entry')} in {cfg_to.module}"
            + (f", {skipped_existing:,} were there already" if skipped_existing else "")
        )

    if twins:
        table = TerminalTable()
        table.add_column("From VA", style="dim")
        table.add_column("To VA")
        table.add_column("Size", justify="right")
        table.add_column("Match")
        table.add_column("Name")
        for t in twins[:100]:
            table.add_row(
                f"0x{t.from_va:08x}",
                f"0x{t.to_va:08x}",
                byte_size(t.size),
                f"[{STATUS_COLORS[t.match_kind]}]{t.match_kind}[/]",
                untrusted_ident(t.name),
            )
        console.print(table)
        if len(twins) > 100:
            console.print(f"{len(twins) - 100:,} more rows. --json prints all.")
        if not apply or dry_run:
            console.print("Dry run: --apply records these as twin entries.")


@sig_build_app.callback(invoke_without_command=True)
def sig_build_main(
    archive: Annotated[
        list[Path],
        typer.Option(
            "--archive", "-a", help="Static archive (.a) or object (.o) input (repeatable)."
        ),
    ],
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Output JSON signature pack path."),
    ],
    arch: Annotated[
        str,
        typer.Option("--arch", help="Target architecture for relocation normalization."),
    ] = "arm32-thumb",
    library: Annotated[
        str,
        typer.Option("--library", help="Library name/version label embedded in the pack."),
    ] = "",
    min_size: Annotated[
        int,
        typer.Option("--min-size", help="Minimum function byte size to index.", min=4),
    ] = 12,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output results as JSON"),
    ] = False,
) -> None:
    """Build a JSON signature pack of relocation-normalized hashes from archives."""
    try:
        pack = build_signature_pack(archive, arch=arch, library=library, min_size=min_size)
    except (FileNotFoundError, ValueError, OSError) as exc:
        error_exit(str(exc), json_mode=json_output)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(pack, indent=2) + "\n", encoding="utf-8")

    summary = {
        "output": str(output),
        "format": pack["format"],
        "library": pack["library"],
        "arch": pack["arch"],
        "entry_count": pack["entry_count"],
        "collisions_dropped": pack["collisions_dropped"],
    }
    if json_output:
        json_print(summary)
        return
    console.print(
        f"Wrote {counted(pack['entry_count'], 'signature')} to {output}, "
        f"{counted(pack['collisions_dropped'], 'collision')} dropped"
    )


@sig_scan_app.callback(invoke_without_command=True)
def sig_scan_main(
    pack: Annotated[
        list[Path],
        typer.Option("--pack", "-p", help="JSON signature pack file from sig-build (repeatable)."),
    ],
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Tag matched LIBRARY VAs in rebrew-functions.toml."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview changes without writing"),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output results as JSON"),
    ] = False,
    target: str | None = TargetOption,
) -> None:
    """Scan a target binary against signature packs to identify LIBRARY functions."""
    if apply and dry_run:
        error_exit("--apply and --dry-run are mutually exclusive.", json_mode=json_output)

    cfg = require_config(target=target, json_mode=json_output)
    loaded_packs: list[dict[str, Any]] = []
    for pack_path in pack:
        if not pack_path.is_file():
            error_exit(f"Signature pack not found: {pack_path}", json_mode=json_output)
        try:
            loaded_packs.append(json.loads(pack_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            error_exit(f"Invalid signature pack {pack_path}: {exc}", json_mode=json_output)

    try:
        target_funcs = load_binary_functions(cfg, verified_only=False)
    except (FileNotFoundError, OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)

    arch = getattr(cfg, "arch", "") or (loaded_packs[0].get("arch", "") if loaded_packs else "")
    matches = scan_with_signature_packs(target_funcs, loaded_packs, arch=arch)

    applied = 0
    skipped_existing = 0
    if apply and not dry_run:
        applied, skipped_existing = apply_sig_scan_matches(cfg, matches)

    exact_count = sum(1 for m in matches if m.status == "EXACT")
    reloc_count = len(matches) - exact_count
    total_bytes = sum(m.size for m in matches)

    if json_output:
        json_print(
            {
                "target": cfg.module,
                "arch": arch,
                "target_functions": len(target_funcs),
                "matched": len(matches),
                "exact": exact_count,
                "reloc": reloc_count,
                "matched_bytes": total_bytes,
                "applied": applied,
                "skipped_existing": skipped_existing,
                "dry_run": dry_run or not apply,
                "matches": [m.to_dict() for m in matches],
            }
        )
        return

    console.print(
        f"{counted(len(matches), 'function')} of {cfg.module} ({arch}) matched, "
        f"{byte_size(total_bytes)}: {exact_count} EXACT, {reloc_count} RELOC"
    )
    if apply and not dry_run:
        console.print(
            f"Recorded {counted(applied, 'LIBRARY entry')} in {cfg.module}"
            + (f", {skipped_existing:,} were there already" if skipped_existing else "")
        )

    if matches:
        table = TerminalTable()
        table.add_column("VA")
        table.add_column("Size", justify="right")
        table.add_column("Status")
        table.add_column("Symbol")
        table.add_column("Library", style="dim")
        for m in matches[:100]:
            table.add_row(
                f"0x{m.va:08x}",
                byte_size(m.size),
                f"[{STATUS_COLORS[m.status]}]{m.status}[/]",
                untrusted_ident(m.symbol),
                untrusted_ident(m.library),
            )
        console.print(table)
        if len(matches) > 100:
            console.print(f"{len(matches) - 100:,} more rows. --json prints all.")
        if not apply or dry_run:
            console.print("Dry run: --apply records these as LIBRARY entries.")
