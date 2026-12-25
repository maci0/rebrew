"""Materialized i386 COFF evidence and complete operand-selected literal audits."""

from __future__ import annotations

from dataclasses import dataclass
lazy import bisect
lazy from typing import Any

from rebrew.compare.coff_reloc import CoffRelocRecord
lazy from rebrew.data.ownership import is_compiler_literal
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.formats.coff import load_coff


@dataclass(frozen=True)
class ObjectLiteral:
    """One actual relocation's literal definition, not a guessed pool address."""

    offset: int
    symbol: str
    relocation_type: int
    value: bytes
    error: str = ""


@dataclass(frozen=True)
class ObjectFunction:
    """Owned bytes and typed fixups for one complete selected native extent."""

    code: bytes
    relocs: tuple[CoffRelocRecord, ...]
    literals: tuple[ObjectLiteral, ...]
    local_symbols: dict[str, int]
    excluded_padding: int


def literal_size(name: str) -> int:
    """Decode a compiler-declared extent; never infer strings from the first NUL.

    String lengths follow LLVM's MicrosoftMangle.cpp mangleStringLiteral /
    mangleNumber (https://clang.llvm.org/doxygen/MicrosoftMangle_8cpp_source.html).
    Unrecognized encodings deliberately have no inferred extent.
    """
    if name.startswith("__real@"):
        parts = name[7:].split("@")
        if (
            len(parts) == 2
            and parts[0] in {"4", "8", "10", "16"}
            and parts[1]
            and all(c in "0123456789abcdefABCDEF" for c in parts[1])
        ):
            return int(parts[0])
        if (
            len(parts) == 1
            and len(parts[0]) in {8, 16, 20, 32}
            and all(c in "0123456789abcdefABCDEF" for c in parts[0])
        ):
            return len(parts[0]) // 2
    if name.startswith(("??_C@_0", "??_C@_1")):
        number = name[7:]
        if number and number[0].isdigit() and number[0].isascii():
            # Modern (LLVM) mangling terminates the number with ``@`` and
            # encodes the extent including the NUL: ``??_C@_04@...`` is a
            # 4-byte literal, like hex ``BC`` = 18 bytes. MSVC6 instead
            # appends its hash directly and encodes characters excluding
            # the NUL (``??_C@_02JBAA@`` = ``"%f"`` + NUL), so its extent
            # is digit + 1 narrow, (digit + 1) * 2 wide.
            if len(number) > 1 and number[1] == "@":
                return int(number[0])
            units = int(number[0]) + 1
            return units * 2 if name[6] == "1" else units
        digits, separator, _ = number.partition("@")
        if separator and digits and len(digits) <= 8 and all("A" <= c <= "P" for c in digits):
            return int("".join(f"{ord(c) - ord('A'):x}" for c in digits), 16)
    raise ValueError("unknown complete compiler-literal extent")


@dataclass
class ParsedCoffObject:
    """Validated i386 COFF object indexed for repeated function lookups."""

    _owner: Any
    raw_len: int
    sections: list[Any]
    indexed: dict[int, tuple[Any, str]]
    by_name: dict[str, list[Any]]
    _func_starts: dict[int, list[int]]
    _section_bytes: dict[int, bytes]
    _section_relocs: dict[int, list[Any]]
    _reloc_addrs: dict[int, list[int]]
    _symbols_by_section: dict[int, list[tuple[int, str]]]

    def _bytes_for(self, section_idx: int) -> bytes:
        cached = self._section_bytes.get(section_idx)
        if cached is not None:
            return cached
        section = self.sections[section_idx - 1]
        zero_filled = bool(int(section.characteristics) & 0x80)
        cached = bytes(section.sizeof_raw_data) if zero_filled else bytes(section.content)
        self._section_bytes[section_idx] = cached
        return cached

    def _relocs_for(self, section_idx: int) -> list[Any]:
        cached = self._section_relocs.get(section_idx)
        if cached is not None:
            return cached
        cached = sorted(self.sections[section_idx - 1].relocations, key=lambda r: int(r.address))
        self._section_relocs[section_idx] = cached
        return cached

    def _reloc_addrs_for(self, section_idx: int) -> list[int]:
        cached = self._reloc_addrs.get(section_idx)
        if cached is not None:
            return cached
        cached = [int(r.address) for r in self._relocs_for(section_idx)]
        self._reloc_addrs[section_idx] = cached
        return cached

    def function(self, symbol: str, size: int) -> ObjectFunction:
        """Read a complete COFF function without trimming code or masking fixups."""
        if not symbol or size <= 0:
            raise ValueError("a native symbol and positive complete extent are required")
        matches = [s for s in self.by_name.get(symbol, ()) if s.section_idx > 0 and s.is_function]
        if len(matches) != 1:
            raise ValueError("select exactly one defined function symbol")
        function = matches[0]
        section_index, start = function.section_idx, function.value
        if not 1 <= section_index <= len(self.sections):
            raise ValueError("object function section is incomplete")
        section = self.sections[section_index - 1]
        if not (int(section.characteristics) & 0x20 and int(section.characteristics) & 0x20000000):
            raise ValueError("object function must occupy an executable code section")
        starts = self._func_starts.get(section_index, ())
        pos = bisect.bisect_right(starts, start)
        boundary = starts[pos] if pos < len(starts) else section.sizeof_raw_data
        end = start + size
        if end > boundary or start < 0 or section.offset + boundary > self.raw_len:
            raise ValueError("native extent exceeds the complete object function span")
        content = self._bytes_for(section_index)
        tail = content[end:boundary]
        if len(tail) > 15 or any(byte not in {0x90, 0xCC} for byte in tail):
            raise ValueError("object function extends beyond the selected native extent")
        code = content[start:end]
        if len(code) != size:
            raise ValueError("truncated object function bytes")
        sec_syms = self._symbols_by_section.get(section_index, ())
        local_symbols: dict[str, int] = {}
        for sym_val, sym_name in sec_syms:
            if start <= sym_val < end:
                local_symbols[sym_name] = sym_val - start
        for name, local_off in local_symbols.items():
            expected = local_off + start
            for s in self.by_name.get(name, ()):
                if s.section_idx > 0 and s.value != expected:
                    raise ValueError("ambiguous object-local symbol")
        relocs: list[CoffRelocRecord] = []
        literals: list[ObjectLiteral] = []
        sec_relocs = self._relocs_for(section_index)
        sec_addrs = self._reloc_addrs_for(section_index)
        first_reloc = bisect.bisect_left(sec_addrs, start - 3)
        for idx in range(first_reloc, len(sec_relocs)):
            reloc = sec_relocs[idx]
            addr = int(reloc.address)
            if addr >= end:
                break
            kind = int(reloc.type) & 0xFFFF
            if addr < start:
                if addr + 4 > start and kind:
                    raise ValueError("relocation crosses the selected native start")
                continue
            offset = addr - start
            if offset + 4 > size and kind:
                raise ValueError("relocation crosses the selected native extent")
            target, name = self.indexed.get(reloc.symbol_idx, (None, ""))
            if target is None or not name:
                raise ValueError("relocation has no valid symbol")
            relocs.append(CoffRelocRecord(offset, kind, name))
            if not is_compiler_literal(name) and not name.startswith("$SG"):
                continue
            error, value = "", b""
            try:
                if kind != 6:
                    raise ValueError("literal reference requires IMAGE_REL_I386_DIR32")
                extent = literal_size(name)
                definitions = [s for s in self.by_name.get(name, ()) if s.section_idx > 0]
                if len(definitions) != 1:
                    raise ValueError("literal definition is absent or ambiguous")
                definition = definitions[0]
                pool_idx = definition.section_idx
                if not 1 <= pool_idx <= len(self.sections):
                    raise ValueError("literal section is incomplete")
                pool = self.sections[pool_idx - 1]
                a, b = definition.value, definition.value + extent
                zero_filled = bool(int(pool.characteristics) & 0x80)
                if (
                    extent <= 0
                    or b > pool.sizeof_raw_data
                    or (not zero_filled and pool.offset + b > self.raw_len)
                ):
                    raise ValueError("literal extent is not completely file-backed in the object")
                addrs = self._reloc_addrs_for(pool_idx)
                i = bisect.bisect_left(addrs, a - 3)
                if i < len(addrs) and addrs[i] < b:
                    raise ValueError("literal payload contains unresolved relocations")
                pool_content = self._bytes_for(pool_idx)
                value = pool_content[a:b]
                if len(value) != extent:
                    raise ValueError("truncated literal payload")
            except ValueError as exc:
                error = str(exc)
            literals.append(ObjectLiteral(offset, name, kind, value, error))
        return ObjectFunction(code, tuple(relocs), tuple(literals), local_symbols, len(tail))


def parse_coff_object(raw: bytes) -> ParsedCoffObject:
    """Parse and validate an i386 COFF object once for repeated function lookups."""
    loaded = load_coff(raw)
    if loaded is None:
        raise ValueError("not a supported COFF object")
    coff, symbols, names = loaded
    if int(coff.header.machine) != 0x14C:
        raise ValueError("object evidence currently requires i386 COFF")
    sections = list(coff.sections)
    # LIEF can return a partial parse after reporting truncated tables.
    if getattr(coff.header, "sizeof_optionalheader", 0) or len(sections) != coff.header.nb_sections:
        raise ValueError("object section table is incomplete or unsupported")
    records = sum(1 + len(s.auxiliary_symbols) for s in symbols)
    if (
        records != coff.header.nb_symbols
        or coff.header.pointerto_symbol_table + records * 18 + 4 > len(raw)
    ):
        raise ValueError("object symbol table is incomplete")
    for candidate in sections:
        if (
            candidate.offset + candidate.sizeof_raw_data > len(raw)
            or len(candidate.content) != candidate.sizeof_raw_data
        ):
            raise ValueError("object section bytes are incomplete")
        if candidate.has_extended_relocations:
            raise ValueError("extended COFF relocation tables are not supported by this audit")
        if (
            candidate.pointerto_relocation + candidate.numberof_relocations * 10 > len(raw)
            or len(candidate.relocations) != candidate.numberof_relocations
        ):
            raise ValueError("object relocation table is incomplete")
    indexed: dict[int, tuple[Any, str]] = {}
    by_name: dict[str, list[Any]] = {}
    func_starts: dict[int, list[int]] = {}
    symbols_by_section: dict[int, list[tuple[int, str]]] = {}
    index = 0
    for s, name in zip(symbols, names, strict=True):
        indexed[index] = (s, name)
        index += 1 + len(s.auxiliary_symbols)
        by_name.setdefault(name, []).append(s)
        sec_idx = s.section_idx
        if sec_idx > 0:
            symbols_by_section.setdefault(sec_idx, []).append((s.value, name))
            if s.is_function:
                func_starts.setdefault(sec_idx, []).append(s.value)
    for starts in func_starts.values():
        starts.sort()
    return ParsedCoffObject(
        _owner=coff,
        raw_len=len(raw),
        sections=sections,
        indexed=indexed,
        by_name=by_name,
        _func_starts=func_starts,
        _section_bytes={},
        _section_relocs={},
        _reloc_addrs={},
        _symbols_by_section=symbols_by_section,
    )


def object_function(raw: bytes, symbol: str, size: int) -> ObjectFunction:
    """Read a complete COFF function without trimming code or masking fixups."""
    if not symbol or size <= 0:
        raise ValueError("a native symbol and positive complete extent are required")
    return parse_coff_object(raw).function(symbol, size)


def _native_span_from(sections: list[Any], data: bytes, va: int, size: int) -> bytes:
    """Read a complete file-backed span using a pre-listed section table.

    ``audit_literals`` probes once per literal; listing ``info.sections`` once
    keeps that loop from rebuilding the candidate walk on every call.
    """
    if size <= 0:
        raise ValueError("native span must have a positive extent")
    candidates = [s for s in sections if s.va <= va and va + size <= s.va + min(s.size, s.raw_size)]
    if len(candidates) != 1:
        raise ValueError("native span is not inside one file-backed section")
    section = candidates[0]
    offset = section.file_offset + va - section.va
    value = data[offset : offset + size]
    if offset < 0 or len(value) != size:
        raise ValueError("native span exceeds the actual file bytes")
    return value


def native_span(info: BinaryInfo, va: int, size: int) -> bytes:
    """Read a complete file-backed native span, excluding BSS and truncated tails."""
    return _native_span_from(list(info.sections.values()), info.data, va, size)


def audit_literals(function: ObjectFunction, info: BinaryInfo, va: int) -> dict[str, Any]:
    """Compare complete values at addresses selected by native relocation operands."""
    if info.arch != "x86_32":
        raise ValueError("literal audit currently requires an x86_32 target")
    sections = list(info.sections.values())
    data = info.data
    native = _native_span_from(sections, data, va, len(function.code))
    rows: list[dict[str, Any]] = []
    for literal in function.literals:
        row: dict[str, Any] = {
            "offset": literal.offset,
            "symbol": literal.symbol,
            "size": len(literal.value),
            "status": "unsupported",
            "reason": literal.error,
        }
        if not literal.error:
            offset = literal.offset
            addend = int.from_bytes(function.code[offset : offset + 4], "little")
            if addend >= len(literal.value):
                row.update(
                    status="unsupported", reason="literal addend is outside its complete extent"
                )
                rows.append(row)
                continue
            base = (int.from_bytes(native[offset : offset + 4], "little") - addend) & 0xFFFFFFFF
            row["native_va"] = base
            try:
                actual = _native_span_from(sections, data, base, len(literal.value))
                row.update(
                    status="equal" if actual == literal.value else "different",
                    reason="",
                    object_hex=literal.value.hex(),
                    native_hex=actual.hex(),
                )
            except ValueError as exc:
                row.update(status="unmapped", reason=str(exc))
        rows.append(row)
    return {
        "va": va,
        "size": len(function.code),
        "literals": rows,
        "complete": all(row["status"] == "equal" for row in rows),
        "excluded_object_padding": function.excluded_padding,
        "placement_verified": False,
        "ownership_verified": False,
    }
