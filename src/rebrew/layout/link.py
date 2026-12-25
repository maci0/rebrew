"""Predict where LINK 6 places every section and COMMON variable of a list of objects.

Contributions keep the order of the command line. Of two COMDATs with one external name the
first stays. With ``/OPT:REF`` unreferenced COMDATs go and equal functions share one address;
LINK picks the survivor of such a group by an unstable sort, this model takes the first.
"""

from __future__ import annotations

lazy from collections.abc import Iterable, Mapping, Sequence

lazy import numpy as np

from rebrew.layout.objects import (
    ABSOLUTE,
    ASSOCIATIVE,
    CODE,
    COMDAT,
    DIR32,
    DISCARDABLE,
    EXTERNAL,
    LINK_INFO,
    LINK_REMOVE,
    NO_SECTION,
    REL32,
    spans,
)
from rebrew.layout.rules import align_up, common_alignment
lazy from rebrew.layout.objects import ObjectTables

#: Output sections of C code, in the order LINK 6 writes them.
SECTIONS = (".text", ".rdata", ".data", ".bss")
ENTRY_POINTS = ("_WinMain@16", "_main", "_wmain", "_wWinMain@16", "_DllMain@12")


class LinkModel:
    """Symbol resolution, dropped sections and order of contributions of one link."""

    def __init__(
        self,
        tables: ObjectTables,
        *,
        opt_ref: bool = False,
        opt_icf: bool | None = None,
        roots: Iterable[str] = ENTRY_POINTS,
        order: Sequence[str] = (),
    ) -> None:
        """Resolve *tables*.

        *roots* are the symbols that start the search of ``/OPT:REF``; *order* holds the linker
        names of an ``/ORDER`` file, whose COMDATs come first. *opt_icf* folds equal functions;
        without it ``/OPT:REF`` decides, as in LINK.
        """
        self.tables = tables
        self.opt_ref = opt_ref
        self.order = order
        self._select_comdats()
        self._resolve_symbols()
        self.live = self.kept.copy()
        #: Section that holds the code of a folded function, else the section itself.
        self.fold = np.arange(len(tables.sec_obj))
        if opt_ref:
            self._mark(roots)
        if opt_ref if opt_icf is None else opt_icf:
            self._fold_equal_functions()
        self.common = self._common_order()

    def _select_comdats(self) -> None:
        t = self.tables
        comdat = (t.sec_flags & COMDAT) != 0
        self.survivor = np.arange(len(t.sec_obj))
        shared = np.flatnonzero(comdat & (t.sec_select != ASSOCIATIVE) & (t.sec_key >= 0))
        shared = shared[t.sym_class[t.sec_key[shared]] == EXTERNAL]
        names = t.sym_name[t.sec_key[shared]]
        first = np.full(len(t.names), -1)
        first[names[::-1]] = shared[::-1]
        self.survivor[shared] = first[names]
        self.kept = self.survivor == np.arange(len(self.survivor))
        child = np.flatnonzero(t.sec_parent >= 0)
        self.kept[child] &= self.kept[t.sec_parent[child]]
        self.kept &= (t.sec_flags & (LINK_INFO | LINK_REMOVE | DISCARDABLE)) == 0

    def _resolve_symbols(self) -> None:
        t = self.tables
        external = t.sym_class == EXTERNAL
        placed = t.sym_sec >= 0
        defines = external & (t.sym_sec != NO_SECTION)
        defines[placed] &= self.survivor[t.sym_sec[placed]] == t.sym_sec[placed]
        definitions = np.flatnonzero(defines)
        self.definition = np.full(len(t.names), -1)
        self.definition[t.sym_name[definitions[::-1]]] = definitions[::-1]
        repeated = definitions[self.definition[t.sym_name[definitions]] != definitions]
        #: Later definitions of a name that already has one (LNK2005 or LNK4006).
        self.duplicates = repeated
        tentative = np.flatnonzero(external & (t.sym_sec == NO_SECTION) & (t.sym_value > 0))
        self.tentative = tentative[self.definition[t.sym_name[tentative]] < 0]
        self.common_size = np.zeros(len(t.names), np.int64)
        np.maximum.at(self.common_size, t.sym_name[self.tentative], t.sym_value[self.tentative])
        # Target of every symbol: a section and offset, a COMMON name, or nothing (a library).
        resolved = np.where(external, self.definition[t.sym_name], np.arange(len(t.sym_obj)))
        known = resolved >= 0
        self.target_section = np.full(len(t.sym_obj), NO_SECTION)
        self.target_section[known] = t.sym_sec[resolved[known]]
        inside = self.target_section >= 0
        self.target_section[inside] = self.survivor[self.target_section[inside]]
        self.target_value = np.zeros(len(t.sym_obj), np.int64)
        self.target_value[known] = t.sym_value[resolved[known]]
        common = external & ~known & (self.common_size[t.sym_name] > 0)
        self.target_common = np.where(common, t.sym_name, -1)

    def _mark(self, roots: Iterable[str]) -> None:
        t = self.tables
        live = self.kept & ((t.sec_flags & COMDAT) == 0)
        ids = (t.name_ids.get(root.encode("latin-1")) for root in roots)
        for name in ids:
            if name is not None and (symbol := self.definition[name]) >= 0:
                live[t.sym_sec[symbol]] = True
        count = np.bincount(t.rel_sec, minlength=len(live))
        first = np.cumsum(count) - count
        target = self.target_section[t.rel_sym]
        # An associative section stays with its parent; nothing has to name it.
        child = np.flatnonzero(t.sec_parent >= 0)
        front = np.flatnonzero(live)
        while len(front):
            found = target[spans(first[front], count[front])]
            follows = child[np.isin(t.sec_parent[child], front)]
            found = np.unique(np.concatenate((found[found >= 0], follows)))
            front = found[~live[found] & self.kept[found]]
            live[front] = True
        self.live = live

    def _fold_equal_functions(self) -> None:
        t = self.tables
        code = np.flatnonzero(self.live & ((t.sec_flags & (COMDAT | CODE)) == COMDAT | CODE))
        groups: dict[tuple[int, bytes], list[int]] = {}
        for section in code.tolist():
            key = (int(t.sec_flags[section]), t.section_bytes(section))
            groups.setdefault(key, []).append(section)
        candidates = [members for members in groups.values() if len(members) > 1]
        count = np.bincount(t.rel_sec, minlength=len(t.sec_obj))
        first = np.cumsum(count) - count
        changed = bool(candidates)
        while changed:
            changed = False
            for members in candidates:
                seen: dict[tuple[bytes, ...], int] = {}
                for section in members:
                    if self.fold[section] != section:
                        continue
                    span = slice(first[section], first[section] + count[section])
                    symbols = t.rel_sym[span]
                    into = self.target_section[symbols]
                    into = np.where(into >= 0, self.fold[into], into)
                    # A library symbol is told apart by its name.
                    name = np.where(into == NO_SECTION, t.sym_name[symbols], -1)
                    columns = (t.rel_offset[span], t.rel_type[span], into, name)
                    values = self.target_value[symbols]
                    key = tuple(column.tobytes() for column in (*columns, values))
                    if (same := seen.setdefault(key, section)) != section:
                        self.fold[section] = same
                        changed = True
            # The survivor of one round can fold into an earlier function in the next.
            while not np.array_equal(last := self.fold[self.fold], self.fold):
                self.fold = last

    def _common_order(self) -> np.ndarray:
        """Names of the COMMON variables in image order."""
        t = self.tables
        names = t.sym_name[self.tentative]
        if self.opt_ref:
            used = np.zeros(len(t.names), bool)
            wanted = self.target_common[t.rel_sym[self.live[t.rel_sec]]]
            used[wanted[wanted >= 0]] = True
            names = names[used[names]]
        unique, first = np.unique(names, return_index=True)
        return unique[np.argsort(first)][::-1]

    def contributions(self, output: str) -> np.ndarray:
        """Sections that reach the output section *output*, in image order.

        A grouped section such as ``.text$x`` is left out: it stands behind the library's code.
        """
        t = self.tables
        name = t.name_ids.get(output.encode("latin-1"), -1)
        used = (t.sec_name == name) & self.live & (self.fold == np.arange(len(self.fold)))
        comdat = (t.sec_flags & COMDAT) != 0
        found = np.flatnonzero(used & ((t.sec_size > 0) | ~comdat))
        if not self.order:
            return found
        rank = {n: r for r, n in enumerate(self.order)}
        keys = t.sec_key[found]
        place = [
            rank.get(t.symbol_name(key), len(rank)) if key >= 0 and is_comdat else len(rank)
            for key, is_comdat in zip(keys.tolist(), comdat[found].tolist(), strict=True)
        ]
        return found[np.argsort(place, kind="stable")]

    def place(
        self, starts: Mapping[str, int], *, common_start: int | None = None
    ) -> tuple[np.ndarray, np.ndarray]:
        """Return the address of every section and of every COMMON name; -1 where none is known.

        *starts* maps output sections to their first address. COMMON variables follow ``.bss``
        unless *common_start* gives the place behind the library's own ``.bss``.
        """
        t = self.tables
        address = np.full(len(t.sec_obj), -1)
        common = np.full(len(t.names), -1)
        alignment = np.left_shift(1, np.maximum((t.sec_flags >> 20 & 15) - 1, 0))
        alignment[(t.sec_flags >> 20 & 15) == 0] = 16
        for output, start in starts.items():
            chosen = self.contributions(output)
            cursor, places = start, []
            for size, align in zip(
                t.sec_size[chosen].tolist(), alignment[chosen].tolist(), strict=True
            ):
                cursor = align_up(cursor, align)
                places.append(cursor)
                cursor += size
            address[chosen] = places
            if output == ".bss":
                cursor = cursor if common_start is None else common_start
                for name, size in zip(
                    self.common.tolist(), self.common_size[self.common].tolist(), strict=True
                ):
                    cursor = align_up(cursor, common_alignment(size))
                    common[name] = cursor
                    cursor += size
        folded = np.flatnonzero(self.fold != np.arange(len(self.fold)))
        address[folded] = address[self.fold[folded]]
        return address, common

    def relocated(
        self, address: np.ndarray, common: np.ndarray, image: np.ndarray, base: int
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Compare every relocated field with a linked image.

        *image* is the mapped image as bytes and *base* its address. Returns the relocations that
        were compared, the predicted and the found field of each. Fields that reach a library or
        an import are left out.
        """
        t = self.tables
        place = address[t.rel_sec]
        own = self.fold[t.rel_sec] == t.rel_sec
        section = self.target_section[t.rel_sym]
        goal = np.full(len(section), -1)
        inside = section >= 0
        goal[inside] = address[section[inside]]
        goal[inside] += np.where(goal[inside] >= 0, self.target_value[t.rel_sym[inside]], 0)
        shared = self.target_common[t.rel_sym]
        goal[shared >= 0] = common[shared[shared >= 0]]
        absolute = section == ABSOLUTE
        goal[absolute] = self.target_value[t.rel_sym[absolute]]
        used = np.flatnonzero(
            own & (place >= 0) & (goal >= 0) & ((t.rel_type == DIR32) | (t.rel_type == REL32))
        )
        at = place[used] + t.rel_offset[used]
        want = goal[used] + dwords(
            np.frombuffer(t.raw, np.uint8), t.sec_raw[t.rel_sec[used]] + t.rel_offset[used]
        )
        want -= np.where(t.rel_type[used] == REL32, at + 4, 0)
        return used, want & 0xFFFFFFFF, dwords(image, at - base)


def dwords(data: np.ndarray, positions: np.ndarray) -> np.ndarray:
    """Read a little-endian dword at every byte position; -1 outside *data*."""
    view = np.ndarray((max(len(data) - 3, 0),), "<u4", data, strides=(1,))
    inside = (positions >= 0) & (positions < len(view))
    result = np.full(len(positions), -1)
    result[inside] = view[positions[inside]]
    return result
