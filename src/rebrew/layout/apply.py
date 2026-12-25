"""Carry out the plan for some units: merge their files, move their variables, compile and compare.

Nothing is written before the new sources compile for every target. A unit is left out when a
function that matched before would not match behind its change, so the tree never loses a match
without a decision.
"""

from __future__ import annotations

import contextlib
import functools
import itertools
import os
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
lazy from collections.abc import Callable, Iterable, Mapping, Sequence
lazy from concurrent.futures import Future
lazy from typing import Any

from rebrew.compiler.compile import effective_compile_flags, extract_include_dirs
from rebrew.compiler.overrides import resolve_compile_overrides_cached
from rebrew.config import ProjectConfig, target_module
from rebrew.layout.c_items import Item, SourceReader, identifiers
from rebrew.layout.evidence import CLASSES, Evidence, native_regions
from rebrew.layout.forks import fork_map
from rebrew.layout.link import LinkModel
from rebrew.layout.merge import Conditions, Definition, Function, Note, UnitMerge
from rebrew.layout.native import BSS, COMMON
from rebrew.layout.project import Native, compile_text, load_native, load_objects
from rebrew.layout.steps import step
from rebrew.layout.unit import check_unit
from rebrew.layout.values import c_string, initial_value
from rebrew.metadata.anchors import parse_address_anchors
from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction, source_inputs
from rebrew.metadata.data import data_file_index
from rebrew.metadata.functions import load_metadata
from rebrew.source.c_rename import c_name_from_symbol
from rebrew.source.rehoming import plan_rehoming, write_rehomings
from rebrew.utils import context_thread_pool, git_text
lazy from rebrew.layout.evidence import Regions
lazy from rebrew.layout.solve import Plan, Variable

_ENCODING = {"encoding": "utf-8", "errors": "surrogateescape"}


def target_defines(configs: Mapping[str, ProjectConfig]) -> dict[str, dict[str, str]]:
    """Macros of every target from its ``defines`` setting."""
    return {
        name: {key: value or "1" for key, _, value in (d.partition("=") for d in cfg.defines)}
        for name, cfg in configs.items()
    }


def include_folders(configs: Iterable[ProjectConfig], sources: Iterable[Path]) -> list[Path]:
    """Project folders the compiler searches for includes, in the order of the flags.

    *sources* are the folders of the C files: the nearest ``rebrew-libraries.toml`` adds flags.
    """
    folders = list(sources)
    found: dict[Path, None] = {}
    for cfg in configs:
        root = cfg.root.resolve()
        tail = [str(cfg.root / cfg.compiler_includes)] if cfg.compiler_includes else []
        flags = {
            resolve_compile_overrides_cached(cfg, folder, "", "", target_module(cfg))[1]: folder
            for folder in folders
        }
        for cflags, folder in flags.items():
            effective = effective_compile_flags(cfg, None, cflags, folder)
            for name in extract_include_dirs(effective, tail=tail):
                path = Path(cfg.root, name)
                if path.is_dir() and path.resolve().is_relative_to(root):
                    found.setdefault(path.resolve())
    return list(found)


_CODE_INCLUDE = re.compile(
    rb'^[ \t]*#[ \t]*include[ \t]*"([^"\n]+\.c)"', re.MULTILINE | re.IGNORECASE
)
_DIRECTIVE = re.compile(rb"^[ \t]*#[^\n]*\n", re.MULTILINE)
_EMPTY_CONDITION = re.compile(
    rb"^[ \t]*#[ \t]*(?:if|ifdef|ifndef)\b[^\n]*\n\s*#[ \t]*endif\b[^\n]*\n", re.MULTILINE
)
#: Edits that need a new text of the unit.
_REWRITES = frozenset({"merge", "move", "define", "class", "order"})


@dataclass(slots=True)
class Change:
    """New state of the sources of one unit."""

    path: str
    #: New text of every changed file; None removes it.
    files: dict[str, str | None]
    #: Moved functions as ``(name, old file, address by target)``.
    moved: list[tuple[str, str, dict[str, int]]]
    #: Moved variables as ``(name, old file)``.
    variables: list[tuple[str, str]]
    notes: list[Note] = field(default_factory=list)
    #: Functions without a body for a target that has them.
    bodies: list[Function] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Task:
    """One new text to compile for one target, with the addresses of its functions."""

    path: str
    target: str
    text: str
    functions: frozenset[int]


@dataclass(frozen=True, slots=True)
class Checked:
    """What one compiled text shows."""

    #: Compiler message when there is no object.
    error: str = ""
    #: Whether each function has its native code.
    equal: Mapping[int, bool] = field(default_factory=dict)
    #: Operands that name another symbol than the native code: function address and offset.
    wrong: frozenset[tuple[int, int]] = frozenset()
    #: Number of layout findings by kind, for a target of the plan.
    findings: Mapping[str, int] | None = None


@dataclass(slots=True)
class Outcome:
    """One unit of a run: its change, what the compiler says, and whether it is accepted."""

    unit: str
    change: Change
    applied: bool = False
    #: Why there is no new text.
    error: str = ""
    compared: int = 0
    equal: int = 0
    gained: int = 0
    lost: list[dict[str, str]] = field(default_factory=list)
    failed: list[dict[str, str]] = field(default_factory=list)
    layout: list[dict[str, Any]] = field(default_factory=list)


class Applier:
    """Applies units of a plan to the sources of a project."""

    def __init__(
        self, plan: Plan, configs: Mapping[str, ProjectConfig], natives: Mapping[str, Native]
    ) -> None:
        """Take the solved *plan*, the settings of all targets and the images of the solved ones."""
        self.plan = plan
        self.configs = dict(configs)
        self.natives = dict(natives)
        self._planned = frozenset(plan.targets)
        self._first = next(iter(self.configs.values()))
        #: State of the metadata before its rows are read.
        self._metadata = coordinated_inputs(self._first.metadata_dir, [])
        self.root = self._first.root.resolve()
        self.defines = target_defines(self.configs)
        self._targets = {target_module(cfg): name for name, cfg in self.configs.items()}
        self._disk_rows = self._load_rows()
        #: File and name of every data row by module and address.
        self._disk_data = {
            (module, va): (file, str(row.get("name") or ""))
            for file, rows in data_file_index(self._first.metadata_dir, copy=False).items()
            for module, va, row in rows
        }
        sources = sorted({(self.root / file).parent for file, _name in self._disk_rows})
        folders = include_folders(self.configs.values(), sources)
        self.reader = SourceReader(self.root, self.defines, folders)
        self._disk_includes = self._find_includes(sources)
        #: State of every file before the first change that touches it.
        self._inputs: dict[str, dict[str, str | None]] = {}
        self._names: dict[str, dict[int, str]] = {}
        self._equal = self._matching_rows()
        self._merged: dict[tuple[Any, ...], tuple[str, list[Note], list[Function]]] = {}
        self._checked: dict[Task, Checked] = {}
        #: Files without functions whose last state does not compile.
        self._each_state: set[str] = set()
        self._regions: dict[str, Regions] = {}
        #: Address of every symbol with one row, and the operands that already name another one.
        self._places: dict[str, dict[str, int]] = {}
        self._wrong: dict[str, set[tuple[int, int]]] = {}
        self.reset()

    def reset(self) -> None:
        """Take the project as it is on disk, without any accepted change."""
        self.reader.reset()
        self.rows = {key: dict(places) for key, places in self._disk_rows.items()}
        #: Targets of every function by file and name.
        self._functions: dict[str, dict[str, frozenset[str]]] = defaultdict(dict)
        for (file, name), places in self.rows.items():
            self._functions[file][name] = frozenset(places)
        self._data_files = {key: file for key, (file, _name) in self._disk_data.items()}
        self._data: dict[str, dict[tuple[str, int], str]] = defaultdict(dict)
        for key, (file, name) in self._disk_data.items():
            self._data[file][key] = name
        self._includes = dict(self._disk_includes)

    def _load_rows(self) -> dict[tuple[str, str], dict[str, int]]:
        """Address by target of every function that has a C file."""
        modules = self._targets
        stored = load_metadata(
            next(iter(self.configs.values())).metadata_dir, deepcopy=False, slim=True
        )
        rows: dict[tuple[str, str], dict[str, int]] = defaultdict(dict)
        #: Target and address of the functions with a stored byte match.
        self._stored: set[tuple[str, int]] = set()
        for (module, va), row in stored.items():
            file = str(row.get("file") or "")
            if module in modules and file.lower().endswith(".c"):
                name = c_name_from_symbol(str(row.get("symbol") or f"_{row.get('name') or ''}"))
                rows[file, name][modules[module]] = va
                if row.get("status") in {"EXACT", "RELOC"}:
                    self._stored.add((modules[module], va))
        return rows

    # -- the new sources

    def unit_path(self, unit: str) -> str:
        """Project path of a unit.

        A source that has the name of the unit stays where it is. Another unit goes below the
        include folder that has most of its folders.
        """
        name = PurePosixPath(unit).name.lower()
        same = Counter(
            file
            for _symbol, file in self.plan.functions[unit]
            if PurePosixPath(file).name.lower() == name
        )
        if same:
            return max(same, key=lambda file: (same[file], file))
        parents = PurePosixPath(unit).parents[::-1]

        def known(folder: Path) -> int:
            return sum((folder / parent).is_dir() for parent in parents)

        folders = [self.root, *self.reader.folders]
        best = max(folders, key=lambda folder: (known(folder), len(folder.parts)))
        return (best / unit).relative_to(self.root).as_posix()

    def units(self) -> list[str]:
        """Every unit of the plan with a source file."""
        return [unit for unit in self.plan.names if self._members(unit)]

    def _members(self, unit: str) -> list[Function]:
        return [
            Function(name, file, frozenset(self.rows[file, name]))
            for symbol, file in self.plan.functions[unit]
            if (file, name := c_name_from_symbol(symbol)) in self.rows
        ]

    def change(self, unit: str) -> Change:
        """Work out the new sources of *unit* without writing them."""
        if unit not in self.plan.functions:
            raise ValueError(f"the plan has no unit {unit}")
        functions = self._members(unit)
        if not functions:
            raise ValueError(f"no function of {unit} has a source file")
        path = self.unit_path(unit)
        files = list(dict.fromkeys(function.path for function in functions))
        if path not in files and self.reader.exists(path):
            if not self._functions.get(path) and not self._data_targets(path):
                raise ValueError(f"{path} is there, but no row names it")
            files.append(path)
        if files == [path] and not any(
            edit["unit"] == unit and edit["edit"] in _REWRITES for edit in self.plan.edits
        ):
            return Change(path, {}, [], [])
        for file in files:
            self._items(file)
        definitions, variables = self._definitions(unit, files)
        text, notes, bodies = self._merge(path, functions, files, definitions)
        result = Change(path, {path: text}, [], variables, list(notes), bodies)
        taken: dict[str, set[str]] = defaultdict(set)
        for function in functions:
            if function.path != path:
                taken[function.path].add(function.name)
                places = self.rows[function.path, function.name]
                result.moved.append((function.name, function.path, dict(places)))
        gone: dict[str, set[str]] = defaultdict(set)
        for name, file in variables:
            gone[file].add(name)
        for file in dict.fromkeys((*taken, *gone)):
            if file == path:
                continue
            if users := self.included.get(file):
                result.notes.append(Note("include", file, f"stays, included by {', '.join(users)}"))
                result.files |= self._without_anchors(file, taken[file] | gone[file])
                continue
            result.files[file] = self._rest(file, taken[file], gone[file])
        result.notes.sort()
        for file in sorted(result.files.keys() - self._inputs.keys()):
            inputs = source_inputs([self.root / file])
            digest = self.reader.digests.get(file)
            if digest is not None and digest not in inputs.values():
                raise ValueError(f"{file} changed after it was read")
            self._inputs[file] = inputs
        return result

    def _items(self, path: str) -> list[Item]:
        """Items of a file; one declaration must not define several variables."""
        items = self.reader.items(path)
        for item in items:
            if item.kind == "data" and len(item.inside) > 1:
                names = ", ".join(item.inside)
                raise ValueError(f"{path}: one declaration defines {names}; give each its own")
        return items

    def _merge(
        self,
        path: str,
        functions: list[Function],
        files: Sequence[str],
        definitions: list[Definition],
    ) -> tuple[str, list[Note], list[Function]]:
        """Text of the unit; the same input is merged once.

        Beside its files a merge reads headers, which stay, and what the files of the
        definitions include and declare, which stays too.
        """
        homes = dict.fromkeys((*files, path))
        data = {file: self._data_targets(file) for file in homes}
        key = (
            path,
            tuple(functions),
            tuple((file, self.reader.texts.get(file), on) for file, on in data.items()),
            tuple(
                (one.name, tuple((item.path, item.text, item.targets) for item in one.items))
                for one in definitions
            ),
        )
        if key not in self._merged:
            merge = UnitMerge(
                self.reader,
                path,
                functions,
                rows={
                    (file, name): targets
                    for file in homes
                    for name, targets in self._functions.get(file, {}).items()
                },
                defines=self.defines,
                variables=definitions,
                data=data,
            )
            self._merged[key] = (merge.run(), list(merge.notes), merge.lost)
        return self._merged[key]

    def accept(self, change: Change) -> None:
        """Make the change part of the state in memory that :meth:`write` writes."""
        for path, text in change.files.items():
            source = None if text is None else text.encode(**_ENCODING)
            self.reader.put(path, source)
            self._includes.pop(path, None)
            if found := self._code_includes(path, source or b""):
                self._includes[path] = found
        here = self._functions[change.path]
        for name, file, places in change.moved:
            del self.rows[file, name], self._functions[file][name]
            self.rows.setdefault((change.path, name), {}).update(places)
            here[name] = frozenset(self.rows[change.path, name])
        for file, key in self._moving_rows(change):
            self._data[change.path][key] = self._data[file].pop(key)
            self._data_files[key] = change.path

    def _moving_rows(self, change: Change) -> list[tuple[str, tuple[str, int]]]:
        """Data rows that go to the file of the unit, with their present file.

        A target outside the plan keeps its definitions as long as their file stays.
        """
        gone = {(file, name) for name, file in change.variables}
        return [
            (file, key)
            for file in sorted(change.files.keys() - {change.path})
            for key, name in self._data.get(file, {}).items()
            if change.files[file] is None
            or ((file, name) in gone and self._targets.get(key[0]) in self.plan.targets)
        ]

    def _data_targets(self, path: str) -> frozenset[str]:
        """Targets that have a variable in a file."""
        modules = {module for module, _va in self._data.get(path, ())}
        return frozenset(self._targets[module] for module in modules & self._targets.keys())

    def _find_includes(self, folders: Iterable[Path]) -> dict[str, list[str]]:
        """C files every source includes as code."""
        found: dict[str, list[str]] = {}
        for source in sorted(path for folder in folders for path in folder.glob("*.[ch]")):
            path = source.relative_to(self.root).as_posix()
            if files := self._code_includes(path, source.read_bytes()):
                found[path] = files
        return found

    def _code_includes(self, path: str, source: bytes) -> list[str]:
        names = (f'"{name.decode(**_ENCODING)}"' for name in _CODE_INCLUDE.findall(source))
        return [file for name in names if (file := self.reader.resolve(name, path))]

    @property
    def included(self) -> dict[str, list[str]]:
        """C files that other sources include as code, with those sources."""
        found: dict[str, list[str]] = {}
        for source, files in sorted(self._includes.items()):
            for file in files:
                found.setdefault(file, []).append(source)
        return found

    def _definitions(
        self, unit: str, files: Sequence[str]
    ) -> tuple[list[Definition], list[tuple[str, str]]]:
        """Variables of the unit with the definitions other files hold."""
        result: list[Definition] = []
        moved: list[tuple[str, str]] = []
        for section, variable in self.plan.placed[unit]:
            name = c_name_from_symbol(variable.name)
            items: list[Item] = []
            for file in self._origins(variable):
                if file in files:
                    continue
                found = [i for i in self._items(file) if (i.kind, i.name) == ("data", name)]
                planned = [
                    item.for_targets(on) for item in found if (on := item.targets & self._planned)
                ]
                if planned:
                    items += planned
                    moved.append((name, file))
            value = functools.partial(self._values, variable)
            sections = {on: CLASSES[storage.place] for on, storage in variable.storage.items()}
            kind = next((s.type for s in variable.storage.values() if s.type), "")
            sizes = {target: storage.size for target, storage in variable.storage.items()}
            result.append(Definition(name, section, tuple(items), value, kind, sizes, sections))
        return result, moved

    def _values(self, variable: Variable, kind: str) -> dict[str, str]:
        """Initial value of a variable of type *kind* in every target that has it."""
        result: dict[str, str] = {}
        for target, storage in variable.storage.items():
            if storage.place in {BSS, COMMON}:
                result[target] = ""
                continue
            data = self.natives[target].image.read(storage.va, storage.size)
            if not kind.partition("[")[0].rstrip().endswith("*"):
                words = {word for (word,) in struct.iter_unpack("<I", data[: len(data) & -4])}
                if words & self._known_names(target).keys():
                    raise ValueError(f"it holds addresses, but its type is {kind}")
            result[target] = initial_value(kind, data, functools.partial(self._pointer, target))
        return result

    def _known_names(self, target: str) -> dict[int, str]:
        """C name of every function and variable of a target by address."""
        if target not in self._names:
            native = self.natives[target]
            names = {row.va: c_name_from_symbol(row.symbol) for row in native.variables}
            names |= {row.va: c_name_from_symbol(row.symbol) for row in native.functions}
            self._names[target] = names
        return self._names[target]

    def _pointer(self, target: str, address: int) -> str:
        """C expression for an address: a function, a variable or a string."""
        if not address:
            return "0"
        name = self._known_names(target).get(address, "")
        if name and not name.startswith("??_C@"):
            return (
                f"&{name}" if address < self.natives[target].image.sections[".rdata"][0] else name
            )
        text = self.natives[target].image.read(address, 1024).partition(b"\0")[0]
        if name or (text and all(32 <= byte < 127 for byte in text)):
            return c_string(text)
        raise ValueError(f"nothing is known at 0x{address:08x}, which its initial value holds")

    def _origins(self, variable: Variable) -> list[str]:
        """Source files whose objects or data rows hold a variable.

        The rows are newer than the objects when an earlier unit moved the definition.
        """
        found: dict[str, None] = {}
        for target, storage in variable.storage.items():
            row = self._data_files.get((target_module(self.configs[target]), storage.va), "")
            if row.lower().endswith(".c") and self.reader.exists(row):
                found.setdefault(row)
            if storage.item < 0:
                continue
            evidence = self.plan.targets[target].native.evidence
            built = evidence.model.tables.paths[evidence.object_of(storage.item)]
            source = built.rpartition(".")[0]
            if source.lower().endswith(".c") and self.reader.exists(source):
                found.setdefault(source)
        return list(found)

    def _without_anchors(self, path: str, names: set[str]) -> dict[str, str | None]:
        """The file without the address comments of definitions whose rows move away."""
        text = self.reader.read(path).decode(**_ENCODING)
        anchors = parse_address_anchors(text, syntax=self._first.address_comments)
        drop = {anchor.line for anchor in anchors if anchor.name in names}
        lines = enumerate(text.split("\n"), 1)
        kept = "\n".join(line for number, line in lines if number not in drop)
        return {path: kept} if drop else {}

    def _rest(self, path: str, functions: set[str], variables: set[str]) -> str | None:
        """What stays of a file, or None when the unit has all of it."""
        known = self._functions.get(path, {}).keys()
        if known and known <= functions:
            return None
        gone = {("func", name) for name in functions} | {("data", name) for name in variables}
        left = {(item.kind, item.name) for item in self.reader.items(path)} - gone
        if not self._staying(path, variables) and not any(
            kind not in {"include", "proto", "extern"} for kind, _name in left
        ):
            return None
        return self._without(path, functions, variables)

    def _staying(self, path: str, variables: set[str]) -> dict[tuple[int, int], frozenset[str]]:
        """Targets outside the plan that keep a definition of *variables*, by its place."""
        outside = self._data_targets(path).union(*self._functions.get(path, {}).values())
        outside -= self._planned
        items = self.reader.items(path)
        moved = {(i.start, i.end) for i in items if i.kind == "data" and i.name in variables}
        result: dict[tuple[int, int], frozenset[str]] = {}
        for item in items:
            place = (item.start, item.end)
            if place in moved and (here := item.targets & outside):
                result[place] = result.get(place, frozenset()) | here
        return result

    @functools.cached_property
    def _conditions(self) -> Conditions:
        return Conditions(self.defines)

    def _without(self, path: str, functions: set[str], variables: set[str]) -> str:
        """Text of a file without the functions and variables that move away."""
        source = self.reader.read(path).replace(b"\r\n", b"\n")
        staying = self._staying(path, variables)
        # Two targets can give one table different names.
        places: dict[tuple[int, int], list[Item]] = defaultdict(list)
        for item in self.reader.items(path):
            places[item.start, item.end].append(item)
        gone = {("func", name) for name in functions} | {("data", name) for name in variables}
        words = set[str]().union(
            *(
                identifiers(item.text)
                for items in places.values()
                if not any((item.kind, item.name) in gone for item in items)
                for item in items
            )
        )
        for (start, end), items in reversed(places.items()):
            moved = [item for item in items if (item.kind, item.name) in gone]
            if not moved:
                continue
            replacement = "".join(
                self._extern(path, item)
                for item in moved
                if item.kind == "data" and item.name in words
            )
            top = min(item.top for item in items)
            if stay := staying.get((start, end)):
                everyone = frozenset[str]().union(*(item.targets for item in items))
                condition = self._conditions.select(stay, everyone & (stay | self._planned))
                text = source[start:end].decode(**_ENCODING)
                other = f"#else\n{replacement}" if replacement else ""
                replacement = f"#if {condition}\n{text}\n{other}#endif\n" if condition else text
                top = start  # with the comments
            # A condition between the comments and the text stays.
            directives = list(_DIRECTIVE.finditer(source, top, start))
            top = directives[-1].end() if directives else top
            before = source[:top].rstrip()
            behind = replacement.encode(**_ENCODING) + source[end:].lstrip()
            source = before + (b"\n\n" if before and behind else b"\n" * bool(before)) + behind
        while (shorter := _EMPTY_CONDITION.sub(b"", source)) != source:
            source = shorter
        return source.decode(**_ENCODING)

    def _extern(self, path: str, item: Item) -> str:
        """Declaration of a variable for the file it leaves, unless the file has one."""
        if self._declared(path, item):
            return ""
        head = re.sub(r"^(?:static|extern)\s+", "", item.text)
        head = re.split(r"\s*=", head, maxsplit=1)[0].rstrip("; \n")
        if head.startswith("#"):  # a condition splits the definition
            base, bracket, rest = item.type.partition("[")
            if "(" in item.type:
                raise ValueError(f"{path}: a condition splits {item.name}")
            head = f"{base} {item.name}{bracket}{rest}"
        return f"extern {head};\n"

    def _declared(self, path: str, item: Item) -> bool:
        """Whether the file or its headers declare the variable for all targets it leaves."""
        wanted = item.targets & self._planned
        seen: dict[str, frozenset[str]] = {}
        self.reader.close(path, wanted, seen)
        found = frozenset[str]().union(
            *(
                other.targets & on
                for file, on in seen.items()
                for other in self.reader.index(file).get((item.space, item.name), ())
                if other.kind == "extern"
            )
        )
        return found >= wanted

    # -- the check

    def run(
        self, units: Sequence[str], folder: Path, jobs: int, *, allow_lost: bool = False
    ) -> list[Outcome]:
        """Accept every unit of *units* that keeps all matches, one behind the other.

        A unit that is not compiled yet counts as good until all texts are known; then the
        units go through again. So the result is that of one unit at a time. Many units change a
        file that only has variables; the compiler sees its last state, and all states only when
        that one has an error.
        """
        self.reset()
        for unit in units:
            if unit not in self.plan.functions:
                raise ValueError(f"the plan has no unit {unit}")
        with step("merge"):
            for merged, inputs in fork_map(self._merge_alone, units, jobs):
                self._merged |= merged
                self._inputs |= inputs
        while True:
            built: dict[Task, Future[Path | str]] = {}
            with step("compile"), context_thread_pool(jobs) as pool:
                try:
                    result = self._pass(
                        units,
                        lambda task: pool.submit(self._compile, task, folder),
                        built,
                        allow_lost,
                    )
                except BaseException:
                    pool.shutdown(cancel_futures=True)
                    raise
            if not built:
                return result
            with step(f"compare {len(built)} objects"):
                self._compare_all({task: future.result() for task, future in built.items()}, jobs)
            self._each_state |= {
                task.path for task in built if not task.functions and self._checked[task].error
            }

    def _pass(
        self,
        units: Sequence[str],
        submit: Callable[[Task], Future[Path | str]],
        built: dict[Task, Future[Path | str]],
        allow_lost: bool,
    ) -> list[Outcome]:
        """Take the units in turn; start the compiles nobody has seen and note them in *built*."""
        self.reset()
        result = []
        last: dict[str, list[Task]] = {}
        for unit in units:
            try:
                change = self.change(unit)
            except ValueError as exc:
                result.append(Outcome(unit, Change("", {}, [], []), error=str(exc)))
                continue
            every = self._tasks(change)
            tasks = [
                task
                for task in every
                if task.functions or task.path == change.path or task.path in self._each_state
            ]
            missing = [task for task in tasks if task not in self._checked]
            missing += {
                before: None
                for task in tasks
                if task in self._checked and task.target not in self.plan.targets
                for va, _offset in sorted(self._checked[task].wrong)
                if (before := self._before(task.target, va)) not in self._checked
            }
            for task in missing:
                if task not in built:
                    built[task] = submit(task)
            outcome = Outcome(unit, change) if missing else self._judge(unit, change, tasks)
            good = not outcome.failed and not change.bodies
            outcome.applied = good and (allow_lost or not outcome.lost)
            if outcome.applied:
                self.accept(change)
                for path in change.files:
                    last[path] = [task for task in every if task.path == path and task not in tasks]
            result.append(outcome)
        if not built:
            for task in itertools.chain.from_iterable(last.values()):
                if task not in self._checked:
                    built[task] = submit(task)
        return result

    def _merge_alone(self, unit: str) -> tuple[dict[Any, Any], dict[str, Any]]:
        """Merge one unit on the sources as they are; most results hold behind other units too."""
        merged, self._merged = self._merged, {}
        inputs, self._inputs = self._inputs, {}
        try:
            with contextlib.suppress(ValueError):  # comes again when it is the unit's turn
                self.change(unit)
            return self._merged, self._inputs
        finally:
            self._merged, self._inputs = merged, inputs

    def _tasks(self, change: Change) -> list[Task]:
        """Texts to compile for a change that is not accepted yet."""
        moved = {(file, name) for name, file, _places in change.moved}
        data = {path: self._data_targets(path) for path in change.files}
        data[change.path] = data.get(change.path, frozenset()) | {
            self._targets[module]
            for _file, (module, _va) in self._moving_rows(change)
            if module in self._targets
        }
        result = []
        included = self.included
        for path, text in change.files.items():
            # A file that stays as an include is compiled with its includer.
            if text is None or (path != change.path and path in included):
                continue
            found: dict[str, set[int]] = {target: set() for target in self.configs}
            for name in self._functions.get(path, ()):
                if (path, name) not in moved:
                    for target, va in self.rows[path, name].items():
                        found[target].add(va)
            if path == change.path:
                for _name, _file, places in change.moved:
                    for target, va in places.items():
                        found[target].add(va)
            result += [
                Task(path, target, text, frozenset(functions))
                for target, functions in found.items()
                if functions or target in data[path]
            ]
        return result

    def _compare_all(self, built: Mapping[Task, Path | str], jobs: int) -> None:
        for target in dict.fromkeys(task.target for task in built):
            native = self._native(target)
            if target not in self._regions:
                self._regions[target] = native_regions(
                    native.image, native.functions, native.variables
                )
                rows = [(row.symbol, row.va) for row in (*native.functions, *native.variables)]
                count = Counter(symbol for symbol, _va in rows)
                self._places[target] = {symbol: va for symbol, va in rows if count[symbol] == 1}
                if target in self.plan.targets:
                    evidence = self.plan.targets[target].native.evidence
                    self._wrong[target] = evidence.wrong_operands(self._places[target])
        found = fork_map(lambda pair: self._compare(*pair), list(built.items()), jobs)
        self._checked |= zip(built, found, strict=True)

    def _compare(self, task: Task, built: Path | str) -> Checked:
        if isinstance(built, str):
            return Checked(built)
        if not task.functions:
            return Checked()
        native = self._native(task.target)
        rows = [
            replace(row, file=task.path)
            if row.va in task.functions
            else replace(row, file="")
            if row.file == task.path
            else row
            for row in native.functions
        ]
        tables = load_objects([built], self.root)
        tables.paths = [f"{task.path}.obj"]
        evidence = Evidence(
            LinkModel(tables),
            native.image,
            rows,
            native.variables,
            regions=self._regions[task.target],
        )
        equal = {
            row.va: bool(evidence.equal[item])
            for item, row in evidence.row.items()
            if row.file == task.path
        }
        if not evidence.row:
            return Checked(equal=equal)
        wrong = frozenset(evidence.wrong_operands(self._places[task.target]))
        if task.target not in self.plan.targets:
            return Checked(equal=equal, wrong=wrong)
        comparison, _elsewhere = check_unit(evidence, native_opt_ref=native.opt_ref)
        findings = dict(sorted(comparison.by_kind.items()))
        return Checked(equal=equal, wrong=wrong, findings=findings)

    def _before(self, target: str, va: int) -> Task:
        """The file on disk that has a function, to see which of its operands were wrong."""
        file = next(
            file for (file, _), places in self._disk_rows.items() if places.get(target) == va
        )
        functions = frozenset(
            places[target]
            for (path, _), places in self._disk_rows.items()
            if path == file and target in places
        )
        text = (self.root / file).read_bytes().decode(**_ENCODING)
        return Task(file, target, text, functions)

    def _new_wrong(self, task: Task) -> set[int]:
        """Functions with an operand that names another symbol than the native code and did not."""
        wrong = self._checked[task].wrong
        if task.target in self.plan.targets:
            return {va for va, _offset in wrong - self._wrong[task.target]}
        # The plan has no objects of this target.
        return {
            va
            for va, offset in wrong
            if (va, offset) not in self._checked[self._before(task.target, va)].wrong
        }

    def _judge(self, unit: str, change: Change, tasks: Sequence[Task]) -> Outcome:
        """What the compiled texts say about a change.

        What matched before comes from the objects of the plan, and from the stored status for
        targets the plan does not cover.
        """
        result = Outcome(unit, change)
        names = {
            (target, va): (name, file)
            for file in {*change.files, *(file for _name, file, _places in change.moved)}
            for name in self._functions.get(file, ())
            for target, va in self.rows[file, name].items()
        }
        order = {target: index for index, target in enumerate(self.configs)}
        for task in sorted(tasks, key=lambda task: order[task.target]):
            checked = self._checked[task]
            if checked.error:
                result.failed.append(
                    {"file": task.path, "target": task.target, "error": checked.error}
                )
            result.compared += len(checked.equal)
            # A field that names another variable than before is a loss too.
            equal = {va for va, same in checked.equal.items() if same} - self._new_wrong(task)
            result.equal += len(equal)
            for va in sorted(task.functions):
                was, now = (task.target, va) in self._equal, va in equal
                result.gained += now and not was
                if was and not now:
                    name, file = names[task.target, va]
                    row = {"file": task.path, "target": task.target, "va": f"0x{va:08x}"}
                    result.lost.append({**row, "name": name, "was": file})
            if task.path == change.path and checked.findings is not None:
                count = sum(checked.findings.values())
                result.layout.append(
                    {"target": task.target, "findings": count, "by_kind": checked.findings}
                )
        return result

    def _native(self, target: str) -> Native:
        if target not in self.natives:
            self.natives[target] = load_native(self.configs[target])
        return self.natives[target]

    def _matching_rows(self) -> set[tuple[str, int]]:
        """Target and address of every function that matches before the change."""
        found = {
            (name, row.va)
            for name, target in self.plan.targets.items()
            for item, row in target.native.evidence.row.items()
            if target.native.evidence.equal[item]
        }
        return found | {
            (target, address) for target, address in self._stored if target not in self.plan.targets
        }

    def _compile(self, task: Task, folder: Path) -> Path | str:
        """The object, or the message of the compiler."""
        try:
            return compile_text(self.configs[task.target], task.text, task.path, folder)
        except ValueError as exc:
            return str(exc)

    # -- the write

    def write(self) -> dict[str, int]:
        """Write the accepted state in one transaction; an error restores everything."""
        texts = self.reader.texts
        if not texts:
            return {"function_rows": 0, "data_rows": 0}
        paths = [self.root / path for path in texts]
        inputs = {key: value for path in texts for key, value in self._inputs[path].items()}
        inputs |= self._metadata
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
        with coordinated_transaction(
            self._first.metadata_dir, paths, expected_inputs=inputs
        ) as staged:
            for path, text in texts.items():
                if text is not None:
                    staged.publish(self.root / path, text)
            return self._move_rows()

    def _move_rows(self) -> dict[str, int]:
        moves: dict[str, list[str]] = {target: [] for target in self.configs}
        old = {
            (target, va): file
            for (file, _name), places in self._disk_rows.items()
            for target, va in places.items()
        }
        for (file, _name), places in self.rows.items():
            for target, va in places.items():
                if old[target, va] != file:
                    moves[target].append(f"{va:#x}={self.configs[target].root / file}")
        plans = [
            plan_rehoming(self.configs[target], found) for target, found in moves.items() if found
        ]
        updates = [
            {
                "module": module,
                "va": va,
                "fields": {"file": file, "moved_from": self._disk_data[module, va][0]},
                "updated_by": "rehome",
            }
            for (module, va), file in self._data_files.items()
            if file != self._disk_data[module, va][0]
        ]
        data = write_rehomings(self._first, plans, updates) if plans or updates else 0
        functions = sum(len(plan.rows) for plan in plans)
        return {"function_rows": functions, "data_rows": data}

    def mentions(self) -> list[str]:
        """Tracked text files that still name a removed file, such as build lists."""
        texts = self.reader.texts
        removed = [path for path, text in texts.items() if text is None]
        if not removed:
            return []
        endings = {
            os.path.relpath(self.root / path, folder)
            for path in removed
            for folder in (self.root, *self.reader.folders)
            if (self.root / path).is_relative_to(folder)
        }
        pattern = "|".join(re.escape(ending) for ending in sorted(endings, key=len))
        try:
            found = git_text(self.root, "grep", "-lIE", "-e", rf"({pattern})\b")
        except RuntimeError, ValueError, OSError:
            return []
        stores = {"rebrew-functions.toml", "rebrew-data.toml"}
        return sorted(set(found.splitlines()) - stores - set(texts))
