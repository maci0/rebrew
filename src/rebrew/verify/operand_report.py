"""Report where and what data matched code reaches in the linked image."""

from __future__ import annotations

import re
from collections import defaultdict
lazy from collections.abc import Mapping
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.binary.analysis import capstone_for
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.data.ownership import cached_parse_link_map
lazy from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.verify.operand_content import ContentCheck, Memory
lazy from rebrew.verify.operand_placement import (
    VariableIndex,
    apply_accepted,
    collect_operands,
    compare_operands,
    equal_constant_at,
    literal_findings,
    target_variables,
)

_ADDRESS = re.compile(r"\b0x[0-9a-f]{4,8}\b")


def _native_references(
    target: BinaryInfo, data: Memory, functions: Mapping[int, tuple[str, int]], matched: set[int]
) -> set[int]:
    """Return the data addresses in native functions outside *matched*."""
    found: set[int] = set()
    decoder = capstone_for(detail=False)
    for va, (_symbol, size) in functions.items():
        if va in matched:
            continue
        code = extract_bytes_at_va(target, va, size, trim_padding=False) or b""
        for _address, _size, _mnemonic, text in decoder.disasm_lite(code, va):
            for word in _ADDRESS.findall(text):
                value = int(word, 16)
                if data.is_data(value):
                    found.add(value)
    return found


def operand_report(cfg: ProjectConfig, image: Path, metadata: Path) -> dict[str, Any]:
    """Compare the data operands of every matched function of *image* with the target."""
    link_map = image.with_suffix(".map")
    if not link_map.is_file():
        raise ValueError(f"operand placement needs the link map {link_map}")
    target, built = load_binary(Path(cfg.target_binary)), load_binary(image)
    if target.format != "pe" or target.arch != "x86_32":
        raise ValueError("operand placement requires an x86_32 PE target")
    symbols = cached_parse_link_map(link_map, image=image)[0]
    found = collect_operands(cfg, image, symbols, target, built)
    if not found.compared and not found.code:
        reasons = ", ".join(f"{count} {reason}" for reason, count in sorted(found.skipped.items()))
        raise ValueError(f"no matched function to compare ({reasons or 'no rows'})")
    module = target_module(cfg)
    addresses: dict[str, set[int]] = defaultdict(set)
    placements: dict[str, set[int]] = defaultdict(set)
    for symbol in symbols:
        placements[symbol.name].add(symbol.va)
        if not symbol.is_function:
            addresses[symbol.name].add(symbol.va)
    data = target_variables(metadata, module, arch=cfg.arch)
    index = VariableIndex(data)
    findings, variables, copies = compare_operands(
        found.operands,
        data,
        {name: next(iter(places)) for name, places in addresses.items() if len(places) == 1},
        lambda variable, delta: equal_constant_at(target, built, variable, delta),
        index=index,
    )
    native = Memory(target)
    functions = {
        va: (str(row.get("symbol") or ""), size)
        for (row_module, va), row in load_metadata(
            cfg.metadata_dir, deepcopy=False, slim=True
        ).items()
        if row_module == module and type(size := row.get("size")) is int and size > 0
    }
    content, behind = ContentCheck(
        native,
        Memory(built),
        index,
        functions,
        placements,
        _native_references(target, native, functions, found.compared),
        found.operands,
        {symbol.name for symbol in symbols if symbol.library},
    ).findings(
        (int(row["function_va"], 16), row["offset"])
        for finding in findings
        for row in finding["operands"]
    )
    literals = literal_findings(
        found.operands,
        data,
        native.is_writable,
        {
            (int(row["function_va"], 16), row["offset"])
            for finding in content
            for row in finding["operands"]
        },
        index=index,
    )
    remaining, allowed, unused = apply_accepted(
        [*found.code, *findings, *content, *literals], cfg.accepted_operands
    )
    return {
        "functions": len(found.compared),
        "operands": len(found.operands),
        "variables": variables,
        "constant_copies": copies,
        "behind_library_data": behind,
        "findings": remaining,
        "accepted": allowed,
        "unused_accepted": unused,
        "skipped": dict(sorted(found.skipped.items())),
    }
