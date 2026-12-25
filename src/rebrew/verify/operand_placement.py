"""Compare where matched code reaches data in the target and in the linked image.

RELOC masks address operands, so a function can match while the link sends it to
other memory. Every address operand of a matched function is read from both
images. Operands that reach one variable in the target must reach one variable
in the link:

- ``split``: another symbol stands for the variable and has its own storage.
- ``neighbour``: the code reaches the variable from the symbol of another
  variable plus an offset, and the link puts the two at another distance.
- ``bound``: a loop over one variable ends at the address of another, and the
  link puts the two at another distance.

- ``literal``: some functions use a compiler's string literal where others use
  a variable, so they miss what the program writes to it.

The data there must be the same too (``content``,
:mod:`rebrew.verify.operand_content`), and a function with a stored RELOC or
EXACT must have the target's code in the link (``code``).

Data metadata supplies the variables and their extents. Imports, code addresses
and object-local labels are outside this check.
"""

from __future__ import annotations

import bisect
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
lazy from collections.abc import Callable, Container, Iterable, Mapping, Sequence
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.binary.analysis import capstone_for
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.data.layout import data_symbol_size, link_objects, link_objects_in
lazy from rebrew.data.ownership import LinkSymbol, is_compiler_literal
lazy from rebrew.formats.binary_loader import extract_bytes_at_va, section_at_va
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.metadata.data import iter_data_symbols, load_data_document
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.object_evidence import (
    ObjectFunction,
    ParsedCoffObject,
    native_span,
    parse_coff_object,
)

_DIR32 = 6
_ORDERED_JUMPS = frozenset({"ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle"})
# Instructions the compiler schedules between a compare and its jump.
_FLAG_NEUTRAL = frozenset({"lea", "mov", "movsx", "movzx", "nop", "pop", "push"})
_JUMP_WINDOW = 4
# Alignment padding between a table and the next variable.
MAX_PADDING = 15
_REGISTER_BASE = re.compile(r"\[[^\]]*\be(?:[a-d]x|[sd]i|[sb]p)\b")


@dataclass(frozen=True, slots=True)
class Variable:
    """One data row of the target: its extent and its name in the link."""

    va: int
    size: int
    name: str
    link_symbol: str

    @property
    def end(self) -> int:
        """Address behind the last byte; a row without a size covers one byte."""
        return self.va + max(self.size, 1)


@dataclass(frozen=True, slots=True)
class Operand:
    """One address operand of a matched function in both images."""

    function: str
    function_va: int
    offset: int
    symbol: str
    addend: int
    native: int
    built: int
    instruction: str = ""
    immediate: bool = False
    indexed: bool = False
    ordered: bool = False
    literal: bool = False

    @property
    def base(self) -> int:
        """Address of the operand's symbol in the target."""
        return self.native - self.addend

    @property
    def delta(self) -> int:
        """Distance from the target's address to the link's."""
        return self.built - self.native


class VariableIndex:
    """Address lookup over the target's data rows. An inner row wins over its container."""

    def __init__(self, variables: Iterable[Variable]) -> None:
        """Sort *variables* by address."""
        self._rows = sorted(variables, key=lambda row: (row.va, -row.size))
        self._starts = [row.va for row in self._rows]
        # Furthest end up to each row, so a lookup stops where nothing can cover it.
        self._reach: list[int] = []
        for row in self._rows:
            self._reach.append(max(row.end, self._reach[-1] if self._reach else 0))

    def owner(self, va: int) -> Variable | None:
        """Return the innermost row that covers *va*."""
        index = bisect.bisect_right(self._starts, va) - 1
        while index >= 0 and self._reach[index] > va:
            if self._rows[index].va <= va < self._rows[index].end:
                return self._rows[index]
            index -= 1
        return None


def target_variables(metadata: Path, module: str, *, arch: str) -> list[Variable]:
    """Read the storage rows of *module*, without views, imports and layout spans."""
    rows: list[Variable] = []
    document = load_data_document(metadata)
    for row_module, va, row in iter_data_symbols(document, None, deepcopy=False):
        kind = row.get("storage_kind", "object")
        if row_module != module or kind not in {"object", "literal"}:
            continue
        name = str(row.get("name") or "")
        link_symbol = str(row.get("link_symbol") or (f"_{name}" if name else ""))
        rows.append(Variable(va, data_symbol_size(row, arch=arch), name, link_symbol))
    return rows


def _instructions(code: bytes, va: int) -> dict[int, tuple[str, str, bool]]:
    """Map every byte offset of *code* to ``(mnemonic, operands, ordered compare)``."""
    decoded = list(capstone_for(detail=False).disasm_lite(code, va))
    result: dict[int, tuple[str, str, bool]] = {}
    for index, (address, size, mnemonic, operands) in enumerate(decoded):
        ordered = False
        if mnemonic == "cmp":
            for following in decoded[index + 1 : index + 1 + _JUMP_WINDOW]:
                if following[2] in _FLAG_NEUTRAL:
                    continue
                ordered = following[2] in _ORDERED_JUMPS
                break
        for byte in range(address - va, address - va + size):
            result[byte] = (mnemonic, operands, ordered)
    return result


def _u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset : offset + 4], "little")


def _masked(raw: bytes, function: ObjectFunction) -> bytes:
    """Blank the relocated fields of *raw*."""
    out = bytearray(raw)
    for reloc in function.relocs:
        if reloc.type:
            out[reloc.offset : reloc.offset + 4] = bytes(4)
    return bytes(out)


def function_operands(
    function: ObjectFunction,
    *,
    name: str,
    va: int,
    native: bytes,
    built: bytes,
    info: BinaryInfo,
    code_sections: Sequence[Any] | None = None,
) -> list[Operand]:
    """Return the data operands of one function, with their addresses in both images."""
    selected = [
        reloc
        for reloc in function.relocs
        if reloc.type == _DIR32
        and reloc.symbol not in function.local_symbols
        and not reloc.symbol.startswith("__imp_")
    ]
    if not selected:
        return []
    code = (
        code_sections
        if code_sections is not None
        else [s for s in info.sections.values() if s.is_code_section]
    )
    instructions = _instructions(native, va)
    operands: list[Operand] = []
    for reloc in selected:
        address = _u32(native, reloc.offset)
        if any(section.va <= address < section.va + section.size for section in code):
            continue
        mnemonic, text, ordered = instructions.get(reloc.offset, ("", "", False))
        # The addend field is unsigned in the object; an index base is negative.
        addend = int.from_bytes(
            function.code[reloc.offset : reloc.offset + 4], "little", signed=True
        )
        immediate = text.rpartition(",")[2].strip() == hex(address)
        operands.append(
            Operand(
                function=name,
                function_va=va,
                offset=reloc.offset,
                symbol=reloc.symbol,
                addend=addend,
                native=address,
                built=_u32(built, reloc.offset),
                instruction=f"{mnemonic} {text}".strip(),
                immediate=immediate,
                indexed=not immediate and _REGISTER_BASE.search(text) is not None,
                ordered=ordered and immediate,
                literal=is_compiler_literal(reloc.symbol) or reloc.symbol.startswith("$SG"),
            )
        )
    return operands


def _location(operand: Operand, expected: int) -> dict[str, Any]:
    return {
        "function": operand.function,
        "function_va": f"0x{operand.function_va:08x}",
        "offset": operand.offset,
        "native": f"0x{operand.native:08x}",
        "expected": f"0x{expected & 0xFFFFFFFF:08x}",
        "actual": f"0x{operand.built:08x}",
        "instruction": operand.instruction,
    }


def _loop_edges(
    operands: Sequence[Operand], index: VariableIndex
) -> tuple[list[tuple[str, Variable, Operand, int]], set[int]]:
    """Return ``(wrong loop ends, ids of operands outside their table by design)``.

    A loop compares its pointer with an address behind its table, and
    ``table[i - 1]`` encodes one before it. Neither reaches the variable there.
    """
    findings: list[tuple[str, Variable, Operand, int]] = []
    settled: set[int] = set()
    starts = [
        (operand, owner)
        for operand in operands
        if operand.immediate
        and not operand.ordered
        and (owner := index.owner(operand.native)) is not None
        and owner.size
    ]
    min_native: dict[tuple[str, int], int] = {}
    for operand in operands:
        key = (operand.symbol, operand.delta)
        prev = min_native.get(key)
        if prev is None or operand.native < prev:
            min_native[key] = operand.native
    for operand in operands:
        if not operand.ordered:
            own = index.owner(operand.base)
            if operand.indexed and own is not None and 0 < own.va - operand.native <= own.size:
                settled.add(id(operand))
            continue
        # Start and end written from one symbol keep their distance in any link.
        if min_native[operand.symbol, operand.delta] < operand.native:
            settled.add(id(operand))
            continue
        tables = [
            (start, table)
            for start, table in starts
            if table.end <= operand.native
            and operand.native - start.native <= table.size + MAX_PADDING
        ]
        if not tables:
            continue
        settled.add(id(operand))
        if all(start.delta != operand.delta for start, _table in tables):
            start, table = max(tables, key=lambda row: row[0].native)
            findings.append(("bound", table, operand, operand.native + start.delta))
    return findings, settled


def compare_operands(
    operands: Sequence[Operand],
    variables: Iterable[Variable],
    placements: Mapping[str, int],
    equal_constant: Callable[[Variable, int], bool],
    *,
    index: VariableIndex | None = None,
) -> tuple[list[dict[str, Any]], int, int]:
    """Return ``(findings, variables compared, operands on a constant's copy)``.

    *placements* maps a link symbol to its only address in the image. A variable
    whose own symbol is absent there is expected where most operands reach it.
    *equal_constant* tells whether a read-only variable has the target's value
    at the given distance; an operand may use any such copy.
    """
    var_index = index if index is not None else VariableIndex(variables)
    by_function: dict[int, list[Operand]] = defaultdict(list)
    for operand in operands:
        if not operand.literal:
            by_function[operand.function_va].append(operand)
    raw: list[tuple[str, Variable, Operand, int]] = []
    groups: dict[Variable, list[Operand]] = defaultdict(list)
    for siblings in by_function.values():
        bounds, settled = _loop_edges(siblings, var_index)
        raw += bounds
        for operand in siblings:
            if id(operand) not in settled:
                variable = var_index.owner(operand.native) or Variable(
                    operand.base, 0, operand.symbol, operand.symbol
                )
                groups[variable].append(operand)
    copies = 0
    for variable, members in groups.items():
        votes = Counter(operand.delta for operand in members)
        choices = sorted(votes, key=lambda value: (-votes[value], value))
        placed = placements.get(variable.link_symbol)
        if placed is not None:
            choices.insert(0, placed - variable.va)
        # The value decides over the count: a tie must not favour a wrong constant.
        delta = next((c for c in choices if equal_constant(variable, c)), choices[0])
        for operand in members:
            if operand.delta == delta:
                continue
            if equal_constant(variable, operand.delta):
                copies += 1
                continue
            inside = variable.va <= operand.base < variable.end
            kind = "split" if inside else "neighbour"
            raw.append((kind, variable, operand, operand.native + delta))
    return _grouped(raw), len(groups), copies


def literal_findings(
    operands: Iterable[Operand],
    variables: Iterable[Variable],
    writable: Callable[[int], bool],
    reported: Container[tuple[int, int]] = (),
    *,
    index: VariableIndex | None = None,
) -> list[dict[str, Any]]:
    """Return addresses that some operands reach as a string literal and others by name.

    A constant text that the target's compiler shares between functions looks
    the same, so *writable* leaves out read-only addresses only. Literals in
    *reported* (function address, offset) already have a finding for their data.
    """
    var_index = index if index is not None else VariableIndex(variables)
    literals: dict[int, list[Operand]] = defaultdict(list)
    named: dict[int, list[Operand]] = defaultdict(list)
    for operand in operands:
        if not operand.literal:
            named[operand.native].append(operand)
        elif (operand.function_va, operand.offset) not in reported:
            literals[operand.native].append(operand)
    raw: list[tuple[str, Variable, Operand, int]] = []
    for native, members in literals.items():
        if native not in named or not writable(native):
            continue
        votes = Counter((operand.symbol, operand.built) for operand in named[native])
        symbol, place = min(votes, key=lambda vote: (-votes[vote], vote))
        variable = var_index.owner(native) or Variable(native, 0, symbol, symbol)
        raw += [("literal", variable, operand, place) for operand in members]
    return _grouped(raw)


def _grouped(raw: Iterable[tuple[str, Variable, Operand, int]]) -> list[dict[str, Any]]:
    """Fold operands with one cause into one finding, most operands first."""
    grouped: dict[tuple[str, str, int], list[tuple[Variable, Operand, int]]] = defaultdict(list)
    for kind, variable, operand, expected in raw:
        grouped[kind, operand.symbol, variable.va].append((variable, operand, expected))
    findings: list[dict[str, Any]] = [
        {
            "kind": kind,
            "symbol": symbol,
            "variable": rows[0][0].name or f"0x{va:08x}",
            "variable_va": f"0x{va:08x}",
            "variable_size": rows[0][0].size,
            "count": len(rows),
            "operands": [
                _location(operand, expected)
                for _variable, operand, expected in sorted(
                    rows, key=lambda row: (row[1].function_va, row[1].offset)
                )
            ],
        }
        for (kind, symbol, va), rows in grouped.items()
    ]
    findings.sort(key=lambda row: (-row["count"], row["variable_va"], row["symbol"], row["kind"]))
    return findings


def apply_accepted(
    findings: Iterable[dict[str, Any]], accepted: Iterable[Mapping[str, str]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, str]]]:
    """Split *findings* into ``(open, accepted with reason, entries without a finding)``."""
    entries = {(entry["symbol"], entry["variable"]): entry["reason"] for entry in accepted}
    used: set[tuple[str, str]] = set()
    remaining: list[dict[str, Any]] = []
    allowed: list[dict[str, Any]] = []
    for finding in findings:
        key = (finding["symbol"], finding["variable"])
        if key in entries:
            used.add(key)
            allowed.append({**finding, "reason": entries[key]})
        else:
            remaining.append(finding)
    unused = [
        {"symbol": symbol, "variable": variable, "reason": reason}
        for (symbol, variable), reason in entries.items()
        if (symbol, variable) not in used
    ]
    return remaining, allowed, unused


def _objects_by_source(cfg: ProjectConfig, image: Path) -> dict[str, list[Path]]:
    """Group the image's objects by the file name of their source."""
    if (image.parent / "CMakeFiles").is_dir():
        objects = link_objects_in(image.parent, image.name)
    else:
        objects = link_objects(Path(cfg.root), image.name)
    grouped: dict[str, list[Path]] = defaultdict(list)
    for obj in objects:
        grouped[obj.stem.lower()].append(obj)
    return grouped


def _source_object(objects: Mapping[str, list[Path]], source: str) -> Path | None:
    """Find the one object of *source*: ``dir/a.c.obj``, or ``a.obj`` of a flat build."""
    path = Path(source)
    tail = tuple(part.lower() for part in (*path.parent.parts, path.name))
    nested = [
        obj
        for obj in objects.get(path.name.lower(), ())
        if tuple(part.lower() for part in (*obj.parent.parts, obj.stem))[-len(tail) :] == tail
    ]
    found = nested or objects.get(path.stem.lower(), [])
    return found[0] if len(found) == 1 else None


def _function_address(rows: Sequence[LinkSymbol], obj: Path) -> int | None:
    """Address of a function in the image; *obj* selects among statics of one name."""
    addresses = {row.va for row in rows}
    if len(addresses) > 1:
        addresses = {row.va for row in rows if Path(row.object).name.lower() == obj.name.lower()}
    return addresses.pop() if len(addresses) == 1 else None


@dataclass
class CollectedOperands:
    """Data operands of the functions whose linked code agrees with the target.

    ``skipped`` counts the other functions by reason. ``code`` holds a finding
    for each of them whose stored status claims a match.
    """

    operands: list[Operand] = field(default_factory=list)
    compared: set[int] = field(default_factory=set)
    skipped: Counter[str] = field(default_factory=Counter)
    code: list[dict[str, Any]] = field(default_factory=list)


def _code_finding(va: int, row: Mapping[str, Any], reason: str) -> dict[str, Any]:
    return {
        "kind": "code",
        "symbol": str(row["symbol"]),
        "variable": str(row.get("name") or row["symbol"]),
        "variable_va": f"0x{va:08x}",
        "variable_size": row["size"],
        "count": 1,
        "status": row["status"],
        "reason": reason,
        "operands": [],
    }


def collect_operands(
    cfg: ProjectConfig,
    image: Path,
    symbols: Sequence[LinkSymbol],
    target: BinaryInfo,
    built: BinaryInfo,
) -> CollectedOperands:
    """Read the data operands of every function that matches in the link.

    A function counts only when its object, the target and the image hold the
    same code outside relocated fields, so stored verdicts are not trusted and
    an object of another build cannot name the operands.
    """
    objects = _objects_by_source(cfg, image)
    functions: dict[str, list[LinkSymbol]] = defaultdict(list)
    for symbol in symbols:
        if symbol.is_function:
            functions[symbol.name].append(symbol)
    module = target_module(cfg)
    result = CollectedOperands()
    skipped = result.skipped
    raw_objects: dict[Path, ParsedCoffObject] = {}
    code_sections = [s for s in target.sections.values() if s.is_code_section]
    rows = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    for (row_module, va), row in rows.items():
        source, symbol, size = row.get("file"), row.get("symbol"), row.get("size")
        if row_module != module or not source or not symbol or type(size) is not int or size < 1:
            continue
        obj = _source_object(objects, str(source))
        if obj is None:
            skipped["no object"] += 1
            continue
        placed = _function_address(functions.get(str(symbol), ()), obj)
        if placed is None:
            skipped["not in the link map"] += 1
            continue
        claimed = row.get("status") in {"RELOC", "EXACT"}
        try:
            parsed = raw_objects.get(obj)
            if parsed is None:
                parsed = parse_coff_object(obj.read_bytes())
                raw_objects[obj] = parsed
            function = parsed.function(str(symbol), size)
            native = native_span(target, va, size)
            linked = native_span(built, placed, size)
        except (OSError, ValueError) as exc:
            skipped["unreadable extent"] += 1
            if claimed:
                result.code.append(_code_finding(va, row, str(exc)))
            continue
        code = _masked(function.code, function)
        if code != _masked(native, function):
            skipped["does not match the target"] += 1
            if claimed:
                result.code.append(_code_finding(va, row, "other code than the target"))
            continue
        if code != _masked(linked, function):
            skipped["object differs from the image"] += 1
            continue
        result.compared.add(va)
        result.operands += function_operands(
            function,
            name=str(row.get("name") or symbol),
            va=va,
            native=native,
            built=linked,
            info=target,
            code_sections=code_sections,
        )
    return result


def _loaded_bytes(info: BinaryInfo, va: int, size: int) -> bytes | None:
    """Return the bytes the loader maps at *va*, with zeros behind the file's data."""
    raw = extract_bytes_at_va(info, va, size, trim_padding=False)
    return None if raw is None else raw.ljust(size, b"\0")


def equal_constant_at(
    target: BinaryInfo, built: BinaryInfo, variable: Variable, delta: int
) -> bool:
    """Whether *built* holds the value of a read-only *variable* at distance *delta*."""
    section = section_at_va(target, variable.va)
    if not variable.size or section is None or section.name != ".rdata":
        return False
    value = _loaded_bytes(target, variable.va, variable.size)
    return value is not None and value == _loaded_bytes(built, variable.va + delta, variable.size)
