"""Observed memory writes in a read-only symbolic execution."""

from __future__ import annotations

from dataclasses import dataclass, field
lazy from collections.abc import Callable
lazy from typing import Any

lazy from rebrew.config import target_module
lazy from rebrew.metadata.data import load_data_metadata
lazy from rebrew.utils import preset_module_key, try_parse_int


def global_ranges(cfg: Any) -> dict[int, tuple[str, int]]:
    """Target data identities and declared extents; an unsized row identifies only its VA.

    ``row.get("size") or 1`` treated ``True`` as extent 1 and kept a
    non-integral float (``12.9``) in VA math. Only a positive integral size
    is an extent; missing, zero, negative, bool, and truncated floats fall
    back to a one-byte VA probe.
    """
    module = preset_module_key(target_module(cfg))
    out: dict[int, tuple[str, int]] = {}
    for (owner, va), row in load_data_metadata(cfg.metadata_dir, deepcopy=False).items():
        if preset_module_key(owner) != module or not row.get("name"):
            continue
        # try_parse_int: bare int() truncates 12.9 -> 12 and reads True as 1.
        parsed = try_parse_int(row.get("size"))
        size = parsed if parsed is not None and parsed > 0 else 1
        out[va] = (row["name"], size)
    return out


@dataclass(slots=True)
class WriteObservations:
    """Collect modeled write destinations on both sides, including incomplete runs."""

    completed: bool = False
    original: set[tuple[int, int]] = field(default_factory=set)
    compiled: set[tuple[int, int]] = field(default_factory=set)
    unresolved: dict[str, int] = field(default_factory=lambda: {"original": 0, "compiled": 0})

    def _observe(self, side: str, writes: set[tuple[int, int]]) -> Callable[[Any], None]:
        def record(state: Any) -> None:
            event = state.inspect.attrs
            condition = event.mem_write_condition
            if condition is not None and state.solver.is_false(condition):
                return
            address = event.mem_write_address
            length = event.mem_write_length
            if length is None:
                # byte_width 0 would ZeroDivisionError and invent no write;
                # treat it as unresolved rather than crashing the prove.
                byte_width = getattr(state.arch, "byte_width", 0)
                if type(byte_width) is not int or byte_width <= 0:
                    self.unresolved[side] += 1
                    return
                length = len(event.mem_write_expr) // byte_width
            operands = []
            for expr in (address, length):
                # type() rejects bool: isinstance(True, int) is True and would
                # record a 1-byte write at address 1.
                if type(expr) is int:
                    operands.append(expr)
                    continue
                values = state.solver.eval_upto(expr, 2)
                if len(values) != 1:
                    self.unresolved[side] += 1
                    return
                value = values[0]
                if type(value) is not int:
                    self.unresolved[side] += 1
                    return
                operands.append(value)
            if operands[1] > 0:
                writes.add((operands[0], operands[1]))

        return record

    def attach(self, original: Any, compiled: Any) -> None:
        """Install after argument setup so synthetic frame and IAT writes are excluded."""
        import angr

        for side, state, writes in (
            ("original", original, self.original),
            ("compiled", compiled, self.compiled),
        ):
            # After the store, angr may already have constrained a symbolic pointer to one address.
            state.inspect.b("mem_write", when=angr.BP_BEFORE, action=self._observe(side, writes))

    def suggestions(self, ranges: dict[int, tuple[str, int]]) -> list[dict[str, Any]]:
        """Map observed byte ranges to declared globals, retaining interior offsets."""
        from bisect import bisect_left

        slots: set[tuple[int, int]] = set()
        ordered = sorted(self.original | self.compiled)
        widest = max((width for _, width in ordered), default=0)
        for base, (_name, size) in ranges.items():
            left = bisect_left(ordered, (base - widest + 1, 0))
            right = bisect_left(ordered, (base + size, 0))
            for address, width in ordered[left:right]:
                watch = max(base, address)
                if watch < address + width:
                    slots.add((base, watch))

        points = sorted({watch for _, watch in slots})
        sides: dict[int, set[str]] = {watch: set() for watch in points}
        for side, events in (("original", self.original), ("compiled", self.compiled)):
            for address, width in events:
                for watch in points[
                    bisect_left(points, address) : bisect_left(points, address + width)
                ]:
                    sides[watch].add(side)
        return [
            {
                "name": ranges[base][0],
                "global_va": f"0x{base:08x}",
                "offset": watch - base,
                "watch_va": f"0x{watch:08x}",
                "original": "original" in sides[watch],
                "compiled": "compiled" in sides[watch],
            }
            for base, watch in sorted(slots)
        ]
