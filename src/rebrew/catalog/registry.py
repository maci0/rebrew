"""catalog/registry.py - Function registry building.

Builds one registry from the target's discovery inventory (``function_structure.json``,
read by :func:`rebrew.catalog.cached_function_list`) and its configured DLL exports.
The inventory is the only size source.
"""

import functools
import logging
import re
from typing import Any, TypedDict
lazy import struct
lazy from collections.abc import Mapping, Sequence
lazy from pathlib import Path

lazy from rebrew.config import ProjectConfig, arch_byte_order, arch_pointer_size
lazy from rebrew.utils import counted, try_parse_int

logger = logging.getLogger(__name__)


@functools.lru_cache(maxsize=16)
def _pair_struct(order: str, ptr_size: int) -> struct.Struct:
    """Two-pointer unpacker for one (order, width); the grid probes every
    gap with the same pair, so rebuilding the format per call was waste."""
    char = "H" if ptr_size == 2 else "I" if ptr_size == 4 else "Q"
    return struct.Struct(f"{order}2{char}")


class RegistryEntry(TypedDict, total=False):
    """Type-safe schema for a single function in the registry.

    All fields are technically optional (``total=False``), but
    ``_new_registry_entry`` always sets every one.  ``detected_by`` names the
    sources that list the VA: ``"list"`` (the inventory) and ``"exports"`` (the
    config's ``dll_exports``).  ``size_by_tool`` holds the inventory size under
    ``"list"``, absent for an export-only VA or one in ``r2_bogus_vas``;
    ``canonical_size`` is that size or 0, and ``size_reason`` is ``"list"`` or ``"none"``.
    """

    detected_by: list[str]
    size_by_tool: dict[str, int]
    list_name: str
    is_thunk: bool
    is_export: bool
    canonical_size: int
    size_reason: str


def _new_registry_entry(
    va: int,
    cfg: ProjectConfig | None,
    *,
    iat_thunks: frozenset[int] = frozenset(),
) -> RegistryEntry:
    """Create a default registry entry for *va*.

    *iat_thunks* is the config's list, already set-ized by the caller: the
    membership test runs once per inventory entry and a linear scan over a
    PE's thunk table made it O(entries x thunks).
    """
    return RegistryEntry(
        detected_by=[],
        size_by_tool={},
        list_name="",
        is_thunk=va in iat_thunks,
        is_export=va in cfg.dll_exports if cfg else False,
        canonical_size=0,
        size_reason="none",
    )


def _entry_for(
    registry: dict[int, RegistryEntry],
    va: int,
    cfg: ProjectConfig | None,
    iat_thunks: frozenset[int],
) -> RegistryEntry:
    """The entry for *va*, created on first sight.

    Build the default entry only on a miss to avoid allocating it for every known VA.
    """
    entry = registry.get(va)
    if entry is None:
        entry = registry[va] = _new_registry_entry(va, cfg, iat_thunks=iat_thunks)
    return entry


# ---------------------------------------------------------------------------
# Jump table detection (shared by registry + grid)
# ---------------------------------------------------------------------------


_X86_NON_PADDING = re.compile(rb"[^\x90\xcc]")


class JumpTableProbe:
    """Pre-resolved jump-table probe for one (arch, endian) pair.

    The coverage grid probes every gap in a section with one pair;
    resolving the pointer width, byte order, and pair unpacker once here
    keeps :func:`is_jump_table`'s per-gap repeats out of that scan.
    """

    __slots__ = ("_is_x86", "_pair", "_ptr_size")

    def __init__(self, arch: str = "x86_32", endian: str = "") -> None:
        self._is_x86 = arch.startswith("x86")
        self._ptr_size = arch_pointer_size(arch)
        self._pair = _pair_struct(arch_byte_order(arch, endian), self._ptr_size)

    def __call__(self, data: bytes, section_va: int, section_size: int) -> bool:
        """Apply the jump-table test with this probe's resolved shape."""
        ptr_size = self._ptr_size
        length = len(data)
        if length < 2 * ptr_size:
            return False
        off = 0
        if self._is_x86:
            while off < length and data[off] in (0x90, 0xCC):
                off += 1
                if off == 8:
                    match = _X86_NON_PADDING.search(data, off)
                    off = match.start() if match is not None else length
                    break
            # NOP/INT3 padding must be whole pointers; 1 to ptr_size-1 bytes
            # would misalign every slot.
            hotpatch = off + 1 < length and data[off] == 0x8B and data[off + 1] == 0xFF
            if off % ptr_size != 0:
                return False
            if hotpatch:
                off += 2
        # The bytes after the prefix are a whole number of pointer-sized entries.
        remaining = length - off
        if remaining < 2 * ptr_size or remaining % ptr_size != 0:
            return False
        first, second = self._pair.unpack_from(data, off)
        end = section_va + section_size
        return section_va <= first < end and section_va <= second < end


def is_jump_table(
    data: bytes, section_va: int, section_size: int, arch: str = "x86_32", endian: str = ""
) -> bool:
    """Check if *data* looks like a jump/switch table (array of .text pointers).

    Skips leading alignment bytes (NOP 0x90, INT3 0xCC, ``mov edi,edi`` 0x8BFF)
    before checking for a run of at least 2 consecutive .text pointers.
    Validates that the pointer array is *arch*-aligned and reads each entry at
    the target's pointer width and byte order, so a 64-bit table is not
    mis-strided and a big-endian one is not read byte-reversed.

    *endian* is the image's own byte order (``BinaryInfo.endian``) and
    overrides *arch*'s default, so a little-endian MIPS build is read
    little-endian rather than as the arch's usual big-endian.  Leave it empty
    when no image was parsed.

    Only x86 targets skip alignment prefixes. Other targets check the pointer array directly.
    """
    return JumpTableProbe(arch, endian)(data, section_va, section_size)


# ---------------------------------------------------------------------------
# Registry builder
# ---------------------------------------------------------------------------


def _inventory_row_fields(
    func: Mapping[str, Any],
) -> tuple[int, int, str] | None:
    """``(va, size, name)`` for one inventory row, or ``None`` when the row is invalid.

    Shared by the full registry walk and the single-VA lookup so both reject
    the same corrupt shapes (float/bool VA or size).
    """
    # try_parse_int, not int(): int(0x1000.9) truncates a float VA/size onto a
    # real function's identity, and int(True) invents VA/size 1.
    raw_va = func["va"]
    va = raw_va if type(raw_va) is int else try_parse_int(raw_va)
    raw_size = func["size"]
    list_size = raw_size if type(raw_size) is int else try_parse_int(raw_size)
    if va is None or list_size is None or va < 0 or list_size < 0:
        return None
    raw_name = func["name"]
    name_str = raw_name if type(raw_name) is str else str(raw_name)
    return va, list_size, name_str


def lookup_registry_entry(
    cfg: ProjectConfig,
    va: int,
    *,
    bin_path: Path | None = None,
) -> RegistryEntry | None:
    """One inventory VA as :func:`build_function_registry` would report it.

    Builds the full registry only when every row must be walked (coverage,
    batch skeleton). A single-VA caller used to pay that full scan plus an
    IAT parse just to ``.get(va)``; this applies the same IAT / ``case.`` /
    ``r2_bogus_vas`` filters to the indexed inventory row alone.
    """
    from rebrew.catalog.loaders import cached_function_by_va

    func = cached_function_by_va(cfg).get(va)
    if func is None:
        return None
    parsed = _inventory_row_fields(func)
    if parsed is None:
        raise ValueError(f"inventory row must carry non-negative integer va/size: {func!r}")
    _va, list_size, name_str = parsed
    if name_str.startswith("case."):
        return None
    path = bin_path if bin_path is not None else getattr(cfg, "target_binary", None)
    if path is not None and Path(path).is_file():
        from rebrew.formats.binary_loader import iat_slot_vas

        if va in iat_slot_vas(path):
            return None
    r2_bogus = set(getattr(cfg, "r2_bogus_vas", []) or ())
    iat_thunks = frozenset(getattr(cfg, "iat_thunks", []) or ())
    exports: dict[int, str] = cfg.dll_exports or {}
    not_bogus = va not in r2_bogus
    return {
        "detected_by": ["list"],
        "size_by_tool": {"list": list_size} if not_bogus else {},
        "list_name": name_str,
        "is_thunk": va in iat_thunks,
        "is_export": va in exports,
        "canonical_size": list_size if not_bogus else 0,
        "size_reason": ("list" if list_size else "none") if not_bogus else "none",
    }


def build_function_registry(
    funcs: Sequence[Mapping[str, Any]], cfg: ProjectConfig | None, bin_path: Path | None = None
) -> dict[int, RegistryEntry]:
    """Build the function registry from the inventory rows *funcs* and the exports.

    Returns a dict keyed by VA; :class:`RegistryEntry` documents the fields.

    VAs inside the PE import-address table are dropped — they are data, not
    functions.  MSVC PEs place the IAT at the START of ``.text`` (before the
    code), so a linear sweep walks it as code and reports a fake function per
    slot (``sym.imp.`` entries from rizin, or generic ``fcn.`` names from
    other sweeps); skeleton generation would create bogus source files for
    them.
    """
    registry: dict[int, RegistryEntry] = {}
    iat_vas = set()
    if bin_path and Path(bin_path).is_file():
        from rebrew.formats.binary_loader import iat_slot_vas

        iat_vas = iat_slot_vas(bin_path)

    # --- Discovery inventory ---
    r2_bogus = set(getattr(cfg, "r2_bogus_vas", []) or ()) if cfg else set()
    iat_thunks = frozenset(getattr(cfg, "iat_thunks", []) or ()) if cfg else frozenset()
    exports: dict[int, str] = cfg.dll_exports if cfg else {}

    reg_get = registry.get
    has_iat = bool(iat_vas)
    has_thunks = bool(iat_thunks)
    has_exports = bool(exports)
    has_bogus = bool(r2_bogus)
    int_type = int
    str_type = str
    if not has_iat and not has_thunks and not has_exports and not has_bogus:
        for func in funcs:
            raw_va = func["va"]
            raw_size = func["size"]
            raw_name = func["name"]
            if (
                type(raw_va) is int_type
                and raw_va >= 0
                and type(raw_size) is int_type
                and raw_size >= 0
                and type(raw_name) is str_type
            ):
                va = raw_va
                list_size = raw_size
                name_str = raw_name
            else:
                parsed = _inventory_row_fields(func)
                if parsed is None:
                    raise ValueError(
                        f"inventory row must carry non-negative integer va/size: {func!r}"
                    )
                va, list_size, name_str = parsed
            if name_str[:5] == "case.":
                continue
            entry = reg_get(va)
            if entry is None:
                registry[va] = {
                    "detected_by": ["list"],
                    "size_by_tool": {"list": list_size},
                    "list_name": name_str,
                    "is_thunk": False,
                    "is_export": False,
                    "canonical_size": list_size,
                    "size_reason": "list" if list_size else "none",
                }
            else:
                if "list" not in entry["detected_by"]:
                    entry["detected_by"].append("list")
                entry["list_name"] = name_str
                entry["size_by_tool"]["list"] = list_size
                entry["canonical_size"] = list_size
                entry["size_reason"] = "list" if list_size else "none"
    else:
        for func in funcs:
            raw_va = func["va"]
            raw_size = func["size"]
            raw_name = func["name"]
            if (
                type(raw_va) is int_type
                and raw_va >= 0
                and type(raw_size) is int_type
                and raw_size >= 0
                and type(raw_name) is str_type
            ):
                va = raw_va
                list_size = raw_size
                name_str = raw_name
            else:
                parsed = _inventory_row_fields(func)
                if parsed is None:
                    raise ValueError(
                        f"inventory row must carry non-negative integer va/size: {func!r}"
                    )
                va, list_size, name_str = parsed
            if has_iat and va in iat_vas:
                continue
            if name_str[:5] == "case.":
                # Ghidra jump-table case labels are data inside the parent
                # function; clustering them breaks overlap checks.
                continue
            entry = reg_get(va)
            if entry is None:
                not_bogus = not has_bogus or va not in r2_bogus
                registry[va] = {
                    "detected_by": ["list"],
                    "size_by_tool": {"list": list_size} if not_bogus else {},
                    "list_name": name_str,
                    "is_thunk": has_thunks and va in iat_thunks,
                    "is_export": has_exports and va in exports,
                    "canonical_size": list_size if not_bogus else 0,
                    "size_reason": ("list" if list_size else "none") if not_bogus else "none",
                }
            else:
                if "list" not in entry["detected_by"]:
                    entry["detected_by"].append("list")
                entry["list_name"] = name_str
                if not has_bogus or va not in r2_bogus:
                    entry["size_by_tool"]["list"] = list_size
                    entry["canonical_size"] = list_size
                    entry["size_reason"] = "list" if list_size else "none"

    # --- Exports ---
    for va in exports:
        entry = _entry_for(registry, va, cfg, iat_thunks)
        if "exports" not in entry["detected_by"]:
            entry["detected_by"].append("exports")

    return registry


def scan_summary(annotations: int, addresses: int, inventory: int, thunks: int) -> str:
    """What a scan found, on one line: annotations in the source, functions in the inventory."""
    shared = f" at {counted(addresses, 'address')}" if addresses != annotations else ""
    listed = f"{counted(inventory, 'function')} in the inventory"
    imports = f", {counted(thunks, 'IAT thunk')} among them" if thunks else ""
    return f"{counted(annotations, 'annotation')}{shared}, {listed}{imports}"


def count_inventory(registry: dict[int, RegistryEntry]) -> tuple[int, int]:
    """``(inventory functions, IAT thunks)`` in *registry*.

    Shared by the catalog CLI and ``rebrew verify`` so both print the same counts.
    """
    listed = 0
    thunks = 0
    for entry in registry.values():
        if "list" in entry["detected_by"]:
            listed += 1
        if entry["is_thunk"]:
            thunks += 1
    return listed, thunks
