"""Carry out the plan for one unit: merge its files, move its variables, compile and compare.

Nothing is written before the new sources compile for every target. A function that matched
before and does not match behind the change stops the write, so the tree never loses a match
without a decision.
"""

from __future__ import annotations

import functools
import os
import re
import struct
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
lazy from collections.abc import Iterable, Mapping, Sequence
lazy from typing import Any

from rebrew.compiler.compile import effective_compile_flags, extract_include_dirs
from rebrew.compiler.overrides import resolve_compile_overrides_cached
from rebrew.config import ProjectConfig, target_module
from rebrew.layout.c_items import Item, SourceReader, identifiers
from rebrew.layout.evidence import Evidence
from rebrew.layout.link import LinkModel
from rebrew.layout.merge import Definition, Function, Note, UnitMerge
from rebrew.layout.project import Native, compile_text, load_native, load_objects
from rebrew.layout.unit import check_unit
from rebrew.layout.values import c_string, initial_value
from rebrew.metadata.anchors import parse_address_anchors
from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction
from rebrew.metadata.data import data_file_index
from rebrew.metadata.functions import load_metadata
from rebrew.source.c_rename import c_name_from_symbol
from rebrew.source.rehoming import plan_rehoming, write_rehomings
from rebrew.utils import git_text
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
    #: State of the files and the metadata the change was worked out from.
    inputs: dict[str, str | None] = field(default_factory=dict)


class Applier:
    """Applies units of a plan to the sources of a project."""

    def __init__(
        self, plan: Plan, configs: Mapping[str, ProjectConfig], natives: Mapping[str, Native]
    ) -> None:
        """Take the solved *plan*, the settings of all targets and the images of the solved ones."""
        self.plan = plan
        self.configs = dict(configs)
        self.natives = dict(natives)
        self._first = next(iter(self.configs.values()))
        self.root = self._first.root.resolve()
        self.defines = target_defines(self.configs)
        self.rows = self._load_rows()
        #: Targets of every function by file and name.
        self._functions: dict[str, dict[str, frozenset[str]]] = defaultdict(dict)
        for (file, name), places in self.rows.items():
            self._functions[file][name] = frozenset(places)
        sources = sorted({(self.root / file).parent for file, _name in self.rows})
        folders = include_folders(self.configs.values(), sources)
        self.reader = SourceReader(self.root, self.defines, folders)
        self._names: dict[str, dict[int, str]] = {}
        self._equal = self._matching_rows()

    def _load_rows(self) -> dict[tuple[str, str], dict[str, int]]:
        """Address by target of every function that has a C file."""
        modules = {target_module(cfg): name for name, cfg in self.configs.items()}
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

    def change(self, unit: str) -> Change:
        """Work out the new sources of *unit* without writing them."""
        if unit not in self.plan.functions:
            raise ValueError(f"the plan has no unit {unit}")
        functions = [
            Function(name, file, frozenset(self.rows[file, name]))
            for symbol, file in self.plan.functions[unit]
            if (file, name := c_name_from_symbol(symbol)) in self.rows
        ]
        if not functions:
            raise ValueError(f"no function of {unit} has a source file")
        path = self.unit_path(unit)
        files = list(dict.fromkeys(function.path for function in functions))
        if path not in files and path in self._functions:
            files.append(path)
        if files == [path] and not any(
            edit["unit"] == unit and edit["edit"] in _REWRITES for edit in self.plan.edits
        ):
            return Change(path, {}, [], [])
        definitions, variables = self._definitions(unit, files)
        merge = UnitMerge(
            self.reader,
            path,
            functions,
            rows={
                (file, name): targets
                for file in dict.fromkeys((*files, path))
                for name, targets in self._functions.get(file, {}).items()
            },
            defines=self.defines,
            variables=definitions,
        )
        result = Change(path, {path: merge.run()}, [], variables)
        result.notes = list(merge.notes)
        result.bodies = merge.lost
        taken: dict[str, set[str]] = defaultdict(set)
        for function in functions:
            if function.path != path:
                taken[function.path].add(function.name)
                places = self.rows[function.path, function.name]
                result.moved.append((function.name, function.path, places))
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
        result.inputs = coordinated_inputs(self._first.metadata_dir, self._paths(result))
        return result

    def _paths(self, change: Change) -> list[Path]:
        return [self.root / path for path in change.files]

    @functools.cached_property
    def included(self) -> dict[str, list[str]]:
        """C files that other sources include as code, with those sources."""
        folders = {(self.root / file).parent for file in self._functions}
        found: dict[str, list[str]] = {}
        for source in sorted(path for folder in folders for path in folder.glob("*.[ch]")):
            path = source.relative_to(self.root).as_posix()
            for name in _CODE_INCLUDE.findall(source.read_bytes()):
                spelled = f'"{name.decode(**_ENCODING)}"'
                if file := self.reader.resolve(spelled, path):
                    found.setdefault(file, []).append(path)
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
                found = [i for i in self.reader.items(file) if (i.kind, i.name) == ("data", name)]
                if found:
                    items += found
                    moved.append((name, file))
            value = functools.partial(self._values, variable, section)
            kind = next((s.type for s in variable.storage.values() if s.type), "")
            sizes = {target: storage.size for target, storage in variable.storage.items()}
            result.append(Definition(name, section, tuple(items), value, kind, sizes))
        return result, moved

    def _values(self, variable: Variable, section: str, kind: str) -> dict[str, str]:
        """Initial value of a variable of type *kind* in every target that has it."""
        if section in {".bss", "COMMON"}:
            return dict.fromkeys(variable.storage, "")
        result: dict[str, str] = {}
        for target, storage in variable.storage.items():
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
            row = self._data_files.get((target, storage.va), "")
            if row.lower().endswith(".c") and (self.root / row).is_file():
                found.setdefault(row)
            if storage.item < 0:
                continue
            evidence = self.plan.targets[target].native.evidence
            built = evidence.model.tables.paths[evidence.object_of(storage.item)]
            source = built.rpartition(".")[0]
            if source.lower().endswith(".c") and (self.root / source).is_file():
                found.setdefault(source)
        return list(found)

    @functools.cached_property
    def _data_files(self) -> dict[tuple[str, int], str]:
        """File of every data row by target and address."""
        modules = {target_module(cfg): name for name, cfg in self.configs.items()}
        return {
            (modules[module], va): file
            for file, rows in data_file_index(self._first.metadata_dir, copy=False).items()
            for module, va, _row in rows
            if module in modules
        }

    def _without_anchors(self, path: str, names: set[str]) -> dict[str, str | None]:
        """The file without the address comments of definitions whose rows move away."""
        text = (self.root / path).read_bytes().decode(**_ENCODING)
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
        if not any(kind not in {"include", "proto", "extern"} for kind, _name in left):
            return None
        return self._without(path, functions, variables)

    def _without(self, path: str, functions: set[str], variables: set[str]) -> str:
        """Text of a file without the functions and variables that move away."""
        source = (self.root / path).read_bytes().replace(b"\r\n", b"\n")
        items = self.reader.items(path)
        kept = [
            item
            for item in items
            if (item.kind, item.name) not in {("func", name) for name in functions}
        ]
        words = set[str]().union(*(identifiers(i.text) for i in kept if i.name not in variables))
        for item in reversed(items):
            replacement = b""
            if item.kind == "data" and item.name in variables:
                if item.name in words and not self._declared(path, item):
                    head = re.sub(r"^(?:static|extern)\s+", "", item.text)
                    head = re.split(r"\s*=", head, maxsplit=1)[0].rstrip("; \n")
                    replacement = f"extern {head};\n".encode(**_ENCODING)
            elif item.kind != "func" or item.name not in functions:
                continue
            # A condition between the comments and the text stays.
            directives = list(_DIRECTIVE.finditer(source, item.top, item.start))
            top = directives[-1].end() if directives else item.top
            before = source[:top].rstrip()
            source = before + b"\n\n" * bool(before) + replacement + source[item.end :].lstrip()
        while (shorter := _EMPTY_CONDITION.sub(b"", source)) != source:
            source = shorter
        return source.decode(**_ENCODING)

    def _declared(self, path: str, item: Item) -> bool:
        """Whether the file or a header it includes declares the variable besides its definition."""
        seen: set[str] = set()
        front = [path]
        while front:
            current = front.pop()
            if current in seen:
                continue
            seen.add(current)
            for other in self.reader.items(current):
                if (other.kind, other.name) == ("extern", item.name):
                    return True
                if other.kind == "include" and (found := self.reader.resolve(other.name, current)):
                    front.append(found)
        return False

    # -- the check

    def compare(self, change: Change, folder: Path, jobs: int) -> dict[str, Any]:
        """Compile the new sources and compare every function with its native code.

        What matched before comes from the objects of the plan, and from the stored status for
        targets the plan does not cover.
        """
        moved = {
            (target, address)
            for _name, _file, places in change.moved
            for target, address in places.items()
        }
        # A file that stays as an include has no functions of its own any more.
        texts = {
            path: text
            for path, text in change.files.items()
            if text is not None and (path == change.path or path not in self.included)
        }
        users: dict[str, set[str]] = {path: set() for path in change.files}
        for (file, _name), places in self.rows.items():
            if file in users:
                users[file].update(places)
        users.setdefault(change.path, set()).update(target for target, _address in moved)
        order = {target: index for index, target in enumerate(self.configs)}
        tasks = [
            (path, target)
            for path in texts
            for target in sorted(users[path], key=order.__getitem__)
        ]
        with ThreadPoolExecutor(jobs) as pool:
            built = list(pool.map(lambda task: self._compile(texts[task[0]], *task, folder), tasks))
        good: dict[tuple[str, int], bool] = {}
        failed: list[dict[str, str]] = []
        layout: list[dict[str, Any]] = []
        for (path, target), (built_file, error) in zip(tasks, built, strict=True):
            if built_file is None:
                failed.append({"file": path, "target": target, "error": error})
                continue
            native = self._native(target)
            rows = [
                replace(row, file=change.path) if (target, row.va) in moved else row
                for row in native.functions
            ]
            tables = load_objects([built_file], self.root)
            tables.paths = [f"{path}.obj"]
            evidence = Evidence(LinkModel(tables), native.image, rows, native.variables)
            for item, row in evidence.row.items():
                if row.file == path:
                    good[target, row.va] = bool(evidence.equal[item])
            if path == change.path and target in self.plan.targets and evidence.row:
                comparison, _elsewhere = check_unit(evidence, native_opt_ref=native.opt_ref)
                kinds = dict(sorted(comparison.by_kind.items()))
                layout.append({"target": target, "findings": sum(kinds.values()), "by_kind": kinds})
        before = self._matched(change)
        lost = [
            {
                "file": change.path if key in moved else file,
                "target": key[0],
                "va": f"0x{key[1]:08x}",
                "name": name,
                "was": file,
            }
            for key, (name, file) in before.items()
            if not good.get(key)
        ]
        return {
            "compared": len(good),
            "equal": sum(good.values()),
            "gained": sum(value and key not in before for key, value in good.items()),
            "lost": lost,
            "failed": failed,
            "layout": layout,
        }

    def _native(self, target: str) -> Native:
        if target not in self.natives:
            self.natives[target] = load_native(self.configs[target])
        return self.natives[target]

    def _matched(self, change: Change) -> dict[tuple[str, int], tuple[str, str]]:
        """Functions of the changed files that match now, with name and file, by address."""
        result: dict[tuple[str, int], tuple[str, str]] = {}
        for (file, name), places in self.rows.items():
            if file in change.files:
                for target, address in places.items():
                    if (target, address) in self._equal:
                        result[target, address] = (name, file)
        order = {target: index for index, target in enumerate(self.configs)}
        return dict(sorted(result.items(), key=lambda entry: (order[entry[0][0]], entry[0][1])))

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

    def _compile(self, text: str, path: str, target: str, folder: Path) -> tuple[Path | None, str]:
        try:
            return compile_text(self.configs[target], text, path, folder), ""
        except ValueError as exc:
            return None, str(exc)

    # -- the write

    def write(self, change: Change) -> dict[str, Any]:
        """Write the files and move the rows in one transaction; an error restores everything."""
        paths = self._paths(change)
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
        with coordinated_transaction(
            self._first.metadata_dir, paths, expected_inputs=change.inputs
        ) as staged:
            for path, text in change.files.items():
                if text is not None:
                    staged.publish(self.root / path, text.encode(**_ENCODING))
            return self._move_rows(change)

    def _move_rows(self, change: Change) -> dict[str, Any]:
        plans = []
        for target, cfg in self.configs.items():
            path = cfg.root / change.path
            moves = [f"{at[target]:#x}={path}" for _name, _file, at in change.moved if target in at]
            if moves:
                plans.append(plan_rehoming(cfg, moves))
        names = {(file, name) for name, file in change.variables}
        removed = {path for path, text in change.files.items() if text is None}
        updates = [
            {
                "module": module,
                "va": va,
                "fields": {"file": change.path, "moved_from": file},
                "updated_by": "rehome",
            }
            for file, rows in sorted(data_file_index(self._first.metadata_dir, copy=False).items())
            for module, va, row in rows
            if file in removed or (file, str(row.get("name") or "")) in names
        ]
        data = write_rehomings(self._first, plans, updates) if plans or updates else 0
        functions = sum(len(plan.rows) for plan in plans)
        return {"function_rows": functions, "data_rows": data}

    def mentions(self, change: Change) -> list[str]:
        """Tracked text files that still name a removed file, such as build lists."""
        removed = [path for path, text in change.files.items() if text is None]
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
        return sorted(set(found.splitlines()) - stores - set(change.files))
