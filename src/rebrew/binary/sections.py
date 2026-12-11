"""sections.py - Binary section and globals helpers.

Provides section parsing from binary headers, global variable
scanning from annotated source files, and shared x86 code-analysis
utilities (back-jump detection, padding trimming).
"""

from __future__ import annotations

import logging
import re
import threading
from typing import TYPE_CHECKING, Any
lazy import unicodedata
lazy from pathlib import Path

lazy from rebrew.config import ProjectConfig
lazy from rebrew.utils import try_parse_int

logger = logging.getLogger(__name__)

_DEFAULT_PADDING: bytes | None = None
_DEFAULT_PADDING_LOCK = threading.Lock()


def _default_padding() -> bytes:
    """``PADDING_BYTES`` as one ``bytes``, built once."""
    with _DEFAULT_PADDING_LOCK:
        global _DEFAULT_PADDING
        if _DEFAULT_PADDING is None:
            from rebrew.formats.binary_loader import PADDING_BYTES

            _DEFAULT_PADDING = bytes(PADDING_BYTES)
        return _DEFAULT_PADDING


def trim_trailing_padding(data: bytes, padding: tuple[int, ...] | None = None) -> int:
    r"""Return the length of *data* after stripping trailing padding bytes.

    >>> trim_trailing_padding(b'\x55\x89\xe5\xcc\xcc')
    3
    >>> trim_trailing_padding(b'\xcc\xcc\xcc')
    0
    """
    # rstrip is the same end-strip. The Python loop was 16 ms for 8000
    # tails and 50 ms for a 1 MB run of padding; coverage export calls this
    # once per function and once per gap.
    pad = _default_padding() if padding is None else bytes(padding)
    return len(data.rstrip(pad))


def is_all_padding(data: bytes, padding: tuple[int, ...] | bytes | None = None) -> bool:
    """True when every byte of *data* is padding (empty counts as all padding)."""
    pad = _default_padding() if padding is None else bytes(padding)
    return not data.strip(pad)


# ``jecxz`` / ``jcxz`` / ``jrcxz`` are relative too, and were never part of the
# out-of-line-tail check (short and near jmp/jcc only).
_NOT_A_BACK_JUMP = frozenset({"jcxz", "jecxz", "jrcxz"})
# Short jcc/jmp, near jmp, and near jcc; prefixes precede these opcode bytes.
_RELATIVE_JUMP_OPCODE = re.compile(rb"[\x70-\x7f\xe9\xeb]|\x0f[\x80-\x8f]")


def has_back_jumps(
    data: bytes,
    func_start_off: int,
    func_end_off: int,
    base_offset: int,
) -> bool:
    """Check if *data* contains relative jumps targeting [*func_start_off*, *func_end_off*).

    *base_offset* is the address where *data* begins (a VA or a section
    offset). Capstone disassembles the bytes as x86-32 and reads each
    relative ``jmp`` / ``jcc`` target. An ``E9`` or ``70``-``7F`` byte inside
    another instruction's immediate is not a jump. Undecodable bytes are
    skipped. Used to identify out-of-line code that belongs to the
    preceding function.
    """
    if not _RELATIVE_JUMP_OPCODE.search(data):
        return False
    from rebrew.binary.analysis import capstone_for

    for _addr, _size, mnemonic, op_str in capstone_for(detail=False).disasm_lite(data, base_offset):
        if not mnemonic.startswith("j") or mnemonic in _NOT_A_BACK_JUMP:
            continue
        try:
            imm = int(op_str, 0)  # Capstone prints targets of 9 or less in decimal.
        except ValueError:  # An indirect or far target is not a relative jump.
            continue
        if func_start_off <= imm < func_end_off:
            return True
    return False


if TYPE_CHECKING:
    from rebrew.formats.binary_model import BinaryInfo


def sections_from_info(info: BinaryInfo) -> dict[str, dict[str, int]]:
    """Build the section metadata dict from an already-loaded ``BinaryInfo``.

    Splits ``.data`` into ``.data`` (raw) + ``.bss`` (zero-fill tail) when
    the raw size is smaller than the virtual size, mirroring how the
    binary loader models the file.
    """
    sections: dict[str, dict[str, int]] = {}
    for name, sec in info.sections.items():
        if name == ".data" and sec.size > sec.raw_size:
            sections[".data"] = {
                "va": sec.va,
                "size": sec.raw_size,
                "fileOffset": sec.file_offset,
            }
            sections[".bss"] = {
                "va": sec.va + sec.raw_size,
                "size": sec.size - sec.raw_size,
                "fileOffset": 0,
            }
        else:
            sections[name] = {
                "va": sec.va,
                "size": sec.size,
                "fileOffset": sec.file_offset,
            }
    return sections


def get_globals(src_dir: Path, cfg: ProjectConfig | None = None) -> dict[int, dict[str, Any]]:
    """Coverage globals from the same source/header inventory as ``rebrew data list``.

    Declaration sites, storage owners and users remain distinct. Durable data
    extents override type estimates; headers and migrated metadata are included.
    """
    from rebrew.data.layout import estimate_type_size
    from rebrew.data.scan import scan_globals

    scan = scan_globals(src_dir, cfg)
    if cfg is not None:
        from rebrew.data.ownership import enrich_library_owners

        enrich_library_owners(scan, cfg)
    # One ancestor probe and one read-only data-store read for the whole
    # global list, the read taken at the first annotated global.
    metadata_dir = cfg.metadata_dir if cfg else src_dir
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None
    globals_dict: dict[int, dict[str, Any]] = {}
    entries = sorted(
        scan.globals.values(),
        key=lambda entry: (
            entry.storage_kind == "span",
            entry.storage_kind == "alias",
            not bool(entry.defined_in or entry.library_owners),
            entry.name == "unknown",
        ),
    )
    for entry in entries:
        if not entry.annotated:
            continue
        meta: dict[str, Any] = {}
        if entry.module:
            if data_entries is None:
                from rebrew.metadata.data import load_data_metadata

                data_entries = load_data_metadata(metadata_dir, deepcopy=False)
            # ASCII module names are already NFC (same skip as nfc_module);
            # get_globals walks every annotated global.
            module_key = (
                entry.module
                if entry.module.isascii()
                else unicodedata.normalize("NFC", entry.module)
            )
            meta = data_entries.get((module_key, entry.va), {})
        row = globals_dict.setdefault(
            entry.va,
            {
                "va": entry.va,
                "name": entry.name,
                "decl": entry.declaration,
                "files": [],
                "module": entry.module,
                "size": meta.get(
                    "size", estimate_type_size(entry.type_str) if entry.type_str else 4
                ),
                "status": meta.get("status", ""),
                "defined_in": [],
                "referenced_in": [],
                "declared_in": [],
                "library_owners": [],
                "generated_owners": [],
                "storage_kind": entry.storage_kind,
                "backing": entry.backing,
            },
        )
        for key in (
            "defined_in",
            "referenced_in",
            "declared_in",
            "library_owners",
            "generated_owners",
        ):
            if entry.name != row["name"] and key in {
                "defined_in",
                "library_owners",
                "generated_owners",
            }:
                continue
            for value in getattr(entry, key):
                if value not in row[key]:
                    row[key].append(value)
        row["files"] = list(row["declared_in"])
        row["owners"] = [
            *row["defined_in"],
            *row["generated_owners"],
            *(f"{owner['library']}:{owner['member']}" for owner in row["library_owners"]),
        ]
    return globals_dict


def get_text_section_size(bin_path: Path, root: Path | None = None, target: str = "") -> int:
    """Get .text section virtual size from binary headers.

    With *root* and *target*, prefer the committed layout package to avoid
    loading LIEF. Otherwise read *bin_path* via LIEF.
    """
    if root is not None and target:
        from rebrew.buildsys.layout_meta import read_layout_header

        hdr = read_layout_header(root, target, bin_path)
        if hdr is not None:
            # try_parse_int: bare int() truncates a hand-edited float
            # text_size (12.9 -> 12) and OverflowError on ±inf crashed
            # status/coverage callers that expected 0 on bad layout.
            size = try_parse_int(hdr.get("text_size"))
            return size if size is not None and size >= 0 else 0
    try:
        from rebrew.formats.binary_loader import load_binary

        info = load_binary(bin_path)
        return info.text_size
    except (ImportError, OSError, KeyError, ValueError, RuntimeError) as exc:
        logger.warning("text section size unavailable for %s: %s", bin_path, exc)
        return 0
