"""Turn the evidence of all targets of one source tree into a plan of source edits.

Every edit is ``forced`` when the native images allow nothing else, ``tied`` when they allow a
few places and a fixed rule took one, and ``free`` when only a property is known, such as the name
of a variable nobody uses. The same inputs always give the same plan.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
lazy from collections.abc import Mapping, Sequence
lazy from typing import Any

from rebrew.layout.evidence import CLASSES
from rebrew.layout.native import BSS, COMMON, DATA, RDATA, NativeUnits, Owners, Storage, UnitRange
from rebrew.layout.rules import ascending, name_bucket
from rebrew.source.c_rename import c_name_from_symbol

#: Kinds of source edits.
EDITS = ("merge", "move", "define", "class", "literal", "order", "rename", "add")
FORCED, TIED, FREE = "forced", "tied", "free"
_SECTIONS = {place: CLASSES[place] for place in (DATA, RDATA, BSS, COMMON)}


@dataclass(slots=True)
class Variable:
    """One variable over all targets."""

    name: str
    storage: dict[str, Storage]
    units: set[str] = field(default_factory=set)
    unit: str = ""

    @property
    def first(self) -> Storage:
        """Storage in the first target that has the variable."""
        return next(iter(self.storage.values()))


@dataclass(slots=True)
class TargetUnits:
    """One target with its units and the owners of its storages."""

    native: NativeUnits
    units: list[UnitRange]
    owners: Owners
    problems: list[str]


class Plan:
    """Units, variables and edits that all targets agree on."""

    def __init__(self, targets: Mapping[str, TargetUnits]) -> None:
        """Solve the layout of *targets*, which stay in this order."""
        self.targets = dict(targets)
        self.edits: list[dict[str, Any]] = []
        self.names = self._unit_order()
        self._home = {name: self._unit_objects(target) for name, target in self.targets.items()}
        self._assign_functions()
        self._pair_variables()
        self._assign_owners()
        #: Functions of each unit in native order, as ``(symbol, file)``.
        self.functions: dict[str, list[tuple[str, str]]] = {}
        #: Variables of each unit in the order of their sections, with the section.
        self.placed: dict[str, list[tuple[str, Variable]]] = {}
        self.units = [self._unit(name) for name in self.names]

    # -- units

    def _unit_order(self) -> list[str]:
        """Unit names in the order of the first target, later ones behind their neighbour."""
        names: list[str] = []
        for target in self.targets.values():
            previous = -1
            for unit in target.units:
                if not unit.name:
                    continue
                if unit.name in names:
                    previous = names.index(unit.name)
                else:
                    previous += 1
                    names.insert(previous, unit.name)
        return names

    @staticmethod
    def _unit_objects(target: TargetUnits) -> dict[int, str]:
        """Unit of every object whose functions all belong to one unit."""
        evidence = target.native.evidence
        found: dict[int, set[int]] = defaultdict(set)
        for index, item in enumerate(target.native.function_items):
            found[evidence.object_of(item)].add(target.owners.unit_of(index))
        return {
            owner: target.units[next(iter(units))].name
            for owner, units in found.items()
            if len(units) == 1
        }

    def _assign_functions(self) -> None:
        """Give every function one unit.

        LINK folds equal functions with ``/OPT:REF``, so one of them can stand in the block of
        another unit. A target linked without it decides, else most targets, else the first.
        """
        places: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
        for name, target in self.targets.items():
            for unit in target.units:
                for row in target.native.functions[unit.first : unit.last]:
                    places[row.symbol, row.file][name] = unit.name
        self.unit_of: dict[tuple[str, str], str] = {}
        #: Functions that stand in the block of another unit, by their own unit.
        self.folded: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row, found in places.items():
            exact = [u for name, u in found.items() if not self.targets[name].native.opt_ref]
            unit = exact[0] if exact else Counter(found.values()).most_common(1)[0][0]
            self.unit_of[row] = unit
            elsewhere: dict[str, list[str]] = defaultdict(list)
            for name, other in found.items():
                if other != unit:
                    elsewhere[other].append(name)
            for other, names in elsewhere.items():
                self.folded[unit].append(
                    {"name": c_name_from_symbol(row[0]), "stands_in": other, "targets": names}
                )
        #: Targets that have each function.
        self.present = {row: frozenset(found) for row, found in places.items()}

    # -- variables

    def _pair_variables(self) -> None:
        """Join the storages of all targets by name.

        Static variables of one name are told apart by their object. Without an object nothing
        says which ones belong together, so each target has its own.
        """
        repeated = {
            name
            for target in self.targets.values()
            for name, count in Counter(s.name for s in target.native.storages).items()
            if count > 1
        }
        by_name: dict[tuple[str, str, int], Variable] = {}
        for name, target in self.targets.items():
            evidence = target.native.evidence
            seen: Counter[tuple[str, str]] = Counter()
            for storage in target.native.storages:
                if storage.literal:
                    continue
                place = ""
                if storage.name in repeated:
                    place = f"target {name}"
                    if storage.item >= 0:
                        place = evidence.model.tables.paths[evidence.object_of(storage.item)]
                key = (storage.name, place)
                entry = by_name.setdefault((*key, seen[key]), Variable(storage.name, {}))
                seen[key] += 1
                entry.storage[name] = storage
        self.variables = list(by_name.values())

    def _assign_owners(self) -> None:
        """Keep the units every target allows; take the one with the most users of several."""
        rank = {name: index for index, name in enumerate(self.names)}
        self.by_unit: dict[str, list[Variable]] = defaultdict(list)
        #: Variables no unit suits in all targets, with the units of each target.
        self.split: list[tuple[Variable, dict[str, set[str]]]] = []
        for variable in self.variables:
            allowed: set[str] | None = None
            by_target: dict[str, set[str]] = {}
            votes: Counter[str] = Counter()
            for name, storage in variable.storage.items():
                target = self.targets[name]
                low, high = target.owners.range[storage.va]
                here = {target.units[index].name for index in range(low, high + 1)} - {""}
                by_target[name] = here
                allowed = here if not allowed or not allowed & here else allowed & here
                votes.update(target.units[target.owners.unit_of(u)].name for u in storage.users)
            if not set.intersection(*by_target.values()) and all(by_target.values()):
                self.split.append((variable, by_target))
            variable.units = allowed or set()
            if variable.units:
                present = {
                    self._home[name].get(self.targets[name].native.evidence.object_of(s.item))
                    for name, s in variable.storage.items()
                    if s.item >= 0
                }
                # Of several units with the same claim the present one stays.
                variable.unit = min(
                    variable.units,
                    key=lambda unit: (-votes[unit], unit not in present, rank[unit]),
                )
                self.by_unit[variable.unit].append(variable)

    def _in_order(
        self, variables: list[Variable]
    ) -> tuple[list[Variable], list[tuple[Variable, list[str]]]]:
        """Put the variables of one section in an order all targets share.

        Return the order and the variables that stand elsewhere in later targets, with those.
        """
        order: list[Variable] = []
        astray: dict[int, tuple[Variable, list[str]]] = {}
        for name in self.targets:
            present = [v for v in variables if name in v.storage]
            present.sort(key=lambda v: v.storage[name].va)
            position = {id(v): index for index, v in enumerate(order)}
            known = [v for v in present if id(v) in position]
            good = {id(known[k]) for k in ascending([position[id(v)] for v in known])}
            for variable in known:
                if id(variable) not in good:
                    astray.setdefault(id(variable), (variable, []))[1].append(name)
            behind: dict[int, list[Variable]] = defaultdict(list)
            anchor = -1
            for variable in present:
                if id(variable) in good:
                    anchor = position[id(variable)]
                elif id(variable) not in position:
                    behind[anchor].append(variable)
            order = [
                *behind[-1],
                *(x for index, v in enumerate(order) for x in (v, *behind[index])),
            ]
        return order, list(astray.values())

    # -- edits

    def _edit(self, kind: str, unit: str, name: str, certainty: str, **details: Any) -> None:
        self.edits.append(
            {
                "edit": kind,
                "unit": unit,
                "name": name,
                "certainty": certainty,
                **{key: value for key, value in details.items() if value not in (None, [], "")},
            }
        )

    def _unit(self, name: str) -> dict[str, Any]:
        """Describe one unit and collect the edits that lead to it."""
        ranges: dict[str, dict[str, Any]] = {}
        functions: list[tuple[str, str]] = []
        astray: dict[tuple[str, str], list[str]] = {}
        for target_name, target in self.targets.items():
            unit = next((u for u in target.units if u.name == name), None)
            if unit is None:
                continue
            rows = target.native.functions[unit.first : unit.last]
            ranges[target_name] = {
                "first": f"0x{rows[0].va:08x}",
                "last": f"0x{rows[-1].va:08x}",
                "functions": len(rows),
            }
            own = [(row.symbol, row.file) for row in rows]
            own = [row for row in own if self.unit_of[row] == name]
            functions = self._merge_functions(functions, own)
            place = {row: index for index, row in enumerate(functions)}
            good = set(ascending([place[row] for row in own]))
            for index, row in enumerate(own):
                if index not in good:
                    astray.setdefault(row, []).append(target_name)
        self.functions[name] = functions
        for (symbol, _file), names in astray.items():
            self._order_edit(name, symbol, ".text", names)
        files = list(dict.fromkeys(file for _symbol, file in functions if file))
        if len(files) > 1:
            self._edit("merge", name, name, FORCED, files=files)
        sections: dict[str, list[dict[str, Any]]] = {}
        placed = self.placed[name] = []
        for place, section in _SECTIONS.items():
            chosen = [v for v in self.by_unit[name] if v.first.place == place]
            literals = [v for v in chosen if self._like_literal(v)]
            for variable in literals:
                self._inline(name, variable)
            order, elsewhere = self._in_order([v for v in chosen if v not in literals])
            for variable, names in elsewhere:
                self._order_edit(name, variable.name, section, names)
            placed += [(section, variable) for variable in order]
            for variable in order:
                self._variable_edits(name, variable, section)
            if place == COMMON:
                self._bucket_edits(name, order)
            if order:
                sections[section] = [
                    {"name": c_name_from_symbol(v.name), "size": v.first.size} for v in order
                ]
        self._hole_edits(name)
        return {
            "unit": name,
            "targets": ranges,
            "files": files,
            "functions": [c_name_from_symbol(symbol) for symbol, _file in functions],
            "folded": self.folded.get(name, []),
            "variables": sections,
        }

    def _order_edit(self, unit: str, symbol: str, section: str, targets: list[str]) -> None:
        self._edit(
            "order",
            unit,
            c_name_from_symbol(symbol),
            FREE,
            section=section,
            targets=targets,
            reason="the targets disagree about its place",
        )

    @staticmethod
    def _merge_functions(
        order: list[tuple[str, str]], rows: list[tuple[str, str]]
    ) -> list[tuple[str, str]]:
        """Insert the functions of another target behind their present neighbours."""
        result = list(order)
        place = {row: index for index, row in enumerate(result)}
        previous = -1
        behind: dict[int, list[tuple[str, str]]] = defaultdict(list)
        for row in rows:
            if row in place:
                previous = place[row]
            else:
                behind[previous].append(row)
        return [
            *behind[-1],
            *(x for index, row in enumerate(result) for x in (row, *behind[index])),
        ]

    def _like_literal(self, variable: Variable) -> bool:
        return all(
            storage.va in self.targets[name].native.like_literal
            for name, storage in variable.storage.items()
        )

    def _inline(self, unit: str, variable: Variable) -> None:
        """A variable that stands like a literal is one: the code names the value itself."""
        name, storage = next(iter(variable.storage.items()))
        native = self.targets[name].native
        self._edit(
            "literal",
            unit,
            c_name_from_symbol(variable.name),
            TIED,
            section=_SECTIONS[storage.place],
            value=self._value(native, storage),
            function=native.functions[storage.users[0]].name,
            reason="it stands where the literals of its first function stand",
        )

    @staticmethod
    def _value(native: NativeUnits, storage: Storage) -> str:
        raw = native.evidence.image.read(storage.va, max(storage.size, 4))
        text = raw.split(b"\0")[0]
        if storage.place == DATA and text:
            return text[:60].decode("latin-1")
        return raw[:16].hex(" ", 4)

    def _variable_edits(self, unit: str, variable: Variable, section: str) -> None:
        """Compare the present definition with the section and unit the images require."""
        name = c_name_from_symbol(variable.name)
        choices = sorted(variable.units) if len(variable.units) > 1 else []
        certainty = TIED if choices else FORCED
        common = {"section": section, "choices": choices, "size": variable.first.size}
        homes: dict[str, list[str]] = defaultdict(list)
        classes: dict[tuple[str, str], list[str]] = defaultdict(list)
        missing: list[str] = []
        for target_name, storage in variable.storage.items():
            evidence = self.targets[target_name].native.evidence
            if storage.item < 0:
                missing.append(target_name)
                continue
            owner = evidence.object_of(storage.item)
            if self._home[target_name].get(owner) != unit:
                homes[evidence.model.tables.paths[owner]].append(target_name)
            now, wanted = evidence.output_name(storage.item), CLASSES[storage.place]
            if now != wanted:
                classes[now, wanted].append(target_name)
        if homes:
            origin = [{"object": path, "targets": names} for path, names in homes.items()]
            self._edit("move", unit, name, certainty, **common, **{"from": origin})
        if missing:
            self._edit(
                "define",
                unit,
                name,
                certainty,
                **common,
                targets=missing,
                reason="no object defines it",
            )
        for (now, wanted), names in classes.items():
            self._edit("class", unit, name, FORCED, section=wanted, now=now, targets=names)

    def _bucket_edits(self, unit: str, order: list[Variable]) -> None:
        """COMMON variables ascend by the hash of their names; list the names that break this."""
        buckets = [name_bucket(c_name_from_symbol(v.name)) for v in order]
        good = ascending(buckets)
        kept = set(good)
        for index, variable in enumerate(order):
            if index in kept:
                continue
            low = max((buckets[k] for k in good if k < index), default=0)
            high = min((buckets[k] for k in good if k > index), default=1023)
            self._edit(
                "rename",
                unit,
                c_name_from_symbol(variable.name),
                FREE,
                section=CLASSES[COMMON],
                bucket=buckets[index],
                buckets=[low, high],
                reason="its hash bucket breaks the address order of its unit",
            )

    def _hole_edits(self, unit: str) -> None:
        """Room nobody names, once per size and neighbour over all targets."""
        found: dict[tuple[str, str, int], dict[str, Any]] = {}
        for target_name, target in self.targets.items():
            index = next((i for i, u in enumerate(target.units) if u.name == unit), None)
            if index is None:
                continue
            for place, section in _SECTIONS.items():
                for before, after, address, size in self._holes(target_name, place):
                    if target.owners.range[after.va][0] != index:
                        continue
                    key = (section, c_name_from_symbol(after.name), size)
                    row = found.setdefault(
                        key,
                        {
                            "behind": c_name_from_symbol(before.name),
                            "value": ""
                            if place in (BSS, COMMON)
                            else target.native.evidence.image.read(address, min(size, 12)).hex(
                                " ", 4
                            ),
                            "addresses": {},
                        },
                    )
                    row["addresses"][target_name] = f"0x{address:08x}"
        for (section, before, size), row in found.items():
            self._edit("add", unit, before, FREE, section=section, size=size, **row)

    def _holes(self, target: str, place: int) -> list[tuple[Storage, Storage, int, int]]:
        cache = self.__dict__.setdefault("_hole_cache", {})
        if (target, place) not in cache:
            cache[target, place] = self.targets[target].native.holes(place)
        return cache[target, place]

    def to_dict(self) -> dict[str, Any]:
        """Return the plan as JSON data."""
        counts: dict[str, Counter[str]] = defaultdict(Counter)
        for edit in self.edits:
            counts[edit["edit"]][edit["certainty"]] += 1
        return {
            "targets": [
                {
                    "target": name,
                    "units": sum(bool(unit.name) for unit in target.units),
                    "problems": target.problems,
                    "contradicted_starts": [
                        {
                            "after": target.native.functions[start.low].name,
                            "up_to": target.native.functions[start.high].name,
                            "variables": [c_name_from_symbol(n) for n in start.names[:6]],
                        }
                        for start in target.native.contradicted_starts(target.units)
                    ],
                }
                for name, target in self.targets.items()
            ],
            "without_common_unit": [
                {
                    "name": c_name_from_symbol(variable.name),
                    "unit": variable.unit,
                    "units": {
                        name: sorted(units, key=self.names.index) for name, units in places.items()
                    },
                }
                for variable, places in self.split
            ],
            "counts": {kind: dict(sorted(count.items())) for kind, count in sorted(counts.items())},
            "units": self.units,
            "items": self.edits,
            "total": len(self.edits),
        }


def read_table(text: str, columns: Sequence[str]) -> list[dict[str, str]]:
    """Read tab-separated *text* with a header line that names at least *columns*."""
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    if not lines:
        raise ValueError("the table is empty")
    header = lines[0].split("\t")
    if missing := [name for name in columns if name not in header]:
        raise ValueError(f"the table has no column {', '.join(missing)}")
    return [dict(zip(header, line.split("\t"), strict=False)) for line in lines[1:]]


def read_units(text: str) -> dict[str, list[tuple[str, int, int]]]:
    """Read a unit list: columns ``unit``, ``target``, ``first`` and ``last``.

    The result maps each target, or its module, to ``(unit, first, last)`` with the addresses of
    the first and the last function. Targets keep the order of the table.
    """
    result: dict[str, list[tuple[str, int, int]]] = {}
    for row in read_table(text, ("unit", "target", "first", "last")):
        try:
            low, high = int(row["first"], 0), int(row["last"], 0)
        except KeyError, ValueError:
            raise ValueError(f"unit {row['unit']}: first and last must be addresses") from None
        result.setdefault(row["target"], []).append((row["unit"], low, high))
    return result
