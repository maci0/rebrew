"""Write the C files of one original unit as one file.

Includes, macros, types and declarations come once, then the variables in the order the plan
asks for, then the functions in native order. Where two files disagree about a name, the text of
one of them changes in a way that keeps its code; every such place is noted.
"""

from __future__ import annotations

import itertools
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
lazy from collections.abc import Callable, Iterable, Mapping, Sequence
lazy from typing import Any

from rebrew.layout.c_items import (
    Item,
    Signature,
    SourceReader,
    declared_name,
    identifiers,
    parse_tree,
    squeeze,
    strip_comments,
)
from rebrew.layout.values import element_size, plain

_NARROW = frozenset({"char", "uchar", "short", "ushort", "signedchar", "BYTE", "WORD"})
_ZERO = re.compile(r"\s*=\s*(?:\{[\s0,{}]*\}|0(?:\.0?f?)?|NULL)\s*;\s*$")
_OPTIMIZE = re.compile(r"optimize\(\s*\"(\w*)\"\s*,\s*(\w+)")
_ALIKE = frozenset({"word", "pointer"})
#: C library functions with the header that declares them; files often declare them by hand.
_LIBRARY: dict[str, str] = {
    name: header
    for header, names in {
        "<string.h>": "memcmp memcpy memmove memset strcat strchr strcmp strcmpi strcpy strdup "
        "stricmp strlen strlwr strncat strncmp strncpy strnicmp strrchr strstr strtok strupr "
        "_strcmpi _stricmp _strlwr _strnicmp _strupr",
        "<stdlib.h>": "abs atof atoi atol calloc exit free itoa malloc qsort rand realloc srand "
        "_itoa",
        "<stdio.h>": "fclose fgets fopen fprintf fputs fread fseek ftell fwrite printf sprintf "
        "sscanf vsprintf",
        "<math.h>": "acos asin atan atan2 ceil cos fabs floor fmod log log10 pow sin sqrt tan",
        "<ctype.h>": "isdigit tolower toupper",
    }.items()
    for name in names.split()
}


@dataclass(frozen=True, slots=True)
class Function:
    """A function of the unit: its C name, its present file and the targets with a row."""

    name: str
    path: str
    targets: frozenset[str]


@dataclass(frozen=True, slots=True)
class Definition:
    """A variable the unit defines, in the order of its section."""

    name: str
    section: str
    #: Definitions of a file outside the unit; empty when a file of the unit has it.
    items: tuple[Item, ...] = ()
    #: Initial value by target for a declared type, where no source has a definition.
    value: Callable[[str], dict[str, str]] | None = None
    #: Type of the data row, for a variable no file of the unit declares.
    type: str = ""
    #: Bytes the variable takes.
    size: int = 0


@dataclass(frozen=True, slots=True, order=True)
class Note:
    """A place where the merge had to decide something, for review."""

    kind: str
    name: str
    text: str


@dataclass(slots=True)
class _Local:
    """How one file sees names that the unit declares in another way."""

    calls: dict[str, tuple[Signature, Signature]] = field(default_factory=dict)
    variables: dict[str, tuple[str, str]] = field(default_factory=dict)
    #: The same for names that differ for some targets only.
    macros: list[Item] = field(default_factory=list)
    #: What the file declares; it calls every other function without a prototype.
    view: _FileView | None = None


# types


def register_class(kind: str) -> str:
    """How a value of the type travels: word, narrow, pointer, float, double or void."""
    text = plain(kind)
    if text.endswith(("*", "]")):
        return "pointer"
    if text in {"float", "double", "void"}:
        return text
    return "narrow" if text in _NARROW else "word"


def _same_types(a: Signature, b: Signature) -> bool:
    return plain(a.returns) == plain(b.returns) and [*map(plain, a.params)] == [
        *map(plain, b.params)
    ]


def compatible(a: Signature, b: Signature) -> bool:
    """Whether C89 accepts both; an empty parameter list goes with promoted parameters."""
    if plain(a.returns) != plain(b.returns):
        return False
    if a.params and b.params:
        return [*map(plain, a.params)] == [*map(plain, b.params)]
    full = a.params or b.params
    return all(register_class(p) not in {"narrow", "float"} and p != "..." for p in full)


def _same_variable(a: str, b: str) -> bool:
    if a.endswith("]") != b.endswith("]"):
        return False
    (base_a, _, rest_a), (base_b, _, rest_b) = (kind.partition("[") for kind in (a, b))
    inner_a, inner_b = (rest.partition("]")[2] for rest in (rest_a, rest_b))
    return plain(base_a) == plain(base_b) and plain(inner_a) == plain(inner_b)


# text


def rename_word(text: str, old: str, new: str) -> str:
    """Rename a name outside literals and comments; ``struct x`` renames the tag only."""
    parts = re.split(r'("(?:\\.|[^"\\\n])*"|/\*.*?\*/)', text, flags=re.DOTALL)
    tag, _, name = old.rpartition(" ")
    head = rf"(?<=\b{tag} )" if tag else r"(?<![\w.])(?<!->)"
    pattern = re.compile(rf"{head}{re.escape(name)}\b")
    return "".join(
        part if index % 2 else pattern.sub(new, part) for index, part in enumerate(parts)
    )


def _cast_variable(name: str, mine: str, other: str) -> str:
    source = name if other.endswith("]") else f"&{name}"
    if not mine.endswith("]"):
        return f"(*({mine}*) {source})"
    inner, _, rest = mine.partition("[")
    rest = rest.partition("]")[2]
    return f"(({inner}{f'(*){rest}' if rest else '*'}) {source})"


def _passes_differently(mine: Signature, other: Signature, given: int, *, used: bool) -> bool:
    """Whether the call passes or returns a value in a way no cast of a value expresses."""
    returned = {register_class(mine.returns), register_class(other.returns)}
    if used and plain(mine.returns) != plain(other.returns) and not returned <= _ALIKE:
        return True
    fixed = [p for p in other.params if p not in {"...", "void"}]
    if other.params and given != len(fixed) and not ("..." in other.params and given > len(fixed)):
        return True
    named = list(itertools.takewhile(lambda p: p != "...", mine.params))
    for index in range(given):
        passed = {
            register_class(params[index]) if index < len(params) else "word"
            for params in (named, fixed)
        }
        if len(passed) > 1 and not passed <= _ALIKE:
            return True
    return False


def _neutral(call: Any) -> bool:
    """Whether word and pointer give the same code: stored, passed on or compared with zero."""
    parent = call.parent
    match parent.type:
        case (
            "assignment_expression"
            | "init_declarator"
            | "argument_list"
            | "return_statement"
            | "cast_expression"
        ):
            return True
        case "unary_expression":
            return parent.children[0].type == "!"
        case "parenthesized_expression":
            return parent.parent.type in {"if_statement", "while_statement"}
        case "binary_expression" if parent.children[1].type in {"==", "!="}:
            return b"0" in {parent.children[0].text, parent.children[2].text}
    return False


class _Rewriter:
    """Puts casts into a function where its file saw another declaration."""

    def __init__(self, item: Item, local: _Local, known: _Known, notes: set[Note]) -> None:
        self.item = item
        self.known = known
        self.local = local
        self.notes = notes
        self.edits: list[tuple[int, int, str]] = []
        self.shadow: set[str] = set()

    def run(self) -> str:
        """Return the new text of the function."""
        code = self.item.text.encode("utf-8", "surrogateescape")
        nodes = list(_walk(parse_tree(code)))
        for node in nodes:
            local = node.type in {"parameter_declaration", "declaration"}
            if local and node.parent.type != "translation_unit":
                declarators = node.children_by_field_name("declarator")
                self.shadow.update(map(declared_name, declarators))
        for name in sorted(self.shadow & set(self.local.variables)):
            self.notes.add(Note("shadow", name, f"{self.item.name} has a local of this name"))
        for node in nodes:
            if node.type == "call_expression":
                self._call(node)
            elif node.type == "identifier":
                self._variable(node)
        for start, end, text in sorted(self.edits, key=lambda e: e[:2], reverse=True):
            code = code[:start] + text.encode("utf-8", "surrogateescape") + code[end:]
        return code.decode("utf-8", "surrogateescape")

    def _call(self, node: Any) -> None:
        function = node.child_by_field_name("function")
        name = function.text.decode("utf-8", "surrogateescape")
        if function.type != "identifier" or name in self.shadow:
            return
        if name in self.local.calls:
            mine, other = self.local.calls[name]
        elif (sig := self._signature(name)) and not self._declared(name):
            mine, other = Signature(name, "int", ()), sig
        else:
            return
        used = node.parent.type != "expression_statement"
        arguments = node.child_by_field_name("arguments").named_children
        given = sum(child.type != "comment" for child in arguments)
        if _passes_differently(mine, other, given, used=used):
            cast = f"(({mine.returns}(*)({', '.join(mine.params)})) {name})"
            self.edits.append((function.start_byte, function.end_byte, cast))
            text = f"{self.item.name} calls it as {mine}, the unit declares {other}"
            self.notes.add(Note("call", name, text))
        elif used and plain(mine.returns) != plain(other.returns) and not _neutral(node):
            self.edits.append((node.start_byte, node.start_byte, f"(({mine.returns}) "))
            self.edits.append((node.end_byte, node.end_byte, ")"))

    def _declared(self, name: str) -> bool:
        view = self.local.view
        return name == self.item.name or view is None or view.declares(name, self.item.targets)

    def _signature(self, name: str) -> Signature | None:
        found = self.known.get("name", name, self.item.targets)
        return next((item.sig for item in found if item.sig), None)

    def _variable(self, node: Any) -> None:
        name = node.text.decode("utf-8", "surrogateescape")
        if name not in self.local.variables or name in self.shadow:
            return
        mine, other = self.local.variables[name]
        parent = node.parent
        if parent.type != "pointer_expression" or parent.children[0].type != "&":
            text = _cast_variable(name, mine, other)
            self.edits.append((node.start_byte, node.end_byte, text))
        elif not mine.endswith("]") and parent.parent.type != "cast_expression":
            self.edits.append((parent.start_byte, parent.end_byte, f"(({mine}*) &{name})"))


def _walk(node: Any) -> Iterable[Any]:
    stack = [node]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


# conditions


class Conditions:
    """Shortest preprocessor conditions for sets of targets."""

    def __init__(self, defines: Mapping[str, Mapping[str, str]]) -> None:
        """Know the macros of each target."""
        everything = frozenset(defines)
        macros = list(dict.fromkeys(name for own in defines.values() for name in own))
        atoms: list[tuple[str, frozenset[str]]] = []
        for macro in macros:
            on = frozenset(target for target, own in defines.items() if macro in own)
            if on != everything:
                atoms += [(f"defined({macro})", on), (f"!defined({macro})", everything - on)]
        self._known = list(atoms)
        for size in (2, 3):
            for group in itertools.combinations(atoms, size):
                texts, sets = zip(*group, strict=True)
                self._known.append((" && ".join(texts), frozenset.intersection(*sets)))
                self._known.append((" || ".join(texts), frozenset.union(*sets)))

    def select(self, targets: frozenset[str], domain: frozenset[str]) -> str:
        """Condition that selects *targets* out of *domain*; empty for all of them."""
        wanted = targets & domain
        if wanted == domain:
            return ""
        for text, selected in self._known:
            if selected & domain == wanted:
                return text
        alone = []
        for target in sorted(wanted):
            text = next((t for t, on in self._known if on & domain == {target}), None)
            if text is None:
                raise ValueError(f"no macro tells {target} from the other targets")
            alone.append(f"({text})")
        return " || ".join(alone)


# names in force


class _Known:
    """Names in force, each with the targets that see it."""

    def __init__(self) -> None:
        self.table: dict[tuple[str, str], list[Item]] = defaultdict(list)

    def add(self, item: Item) -> None:
        self.table[item.space, item.name].append(item)

    def get(self, space: str, name: str, targets: frozenset[str]) -> list[Item]:
        return [i for i in self.table.get((space, name), ()) if i.targets & targets]

    def find(self, item: Item) -> list[Item]:
        return self.get(item.space, item.name, item.targets)


class _FileView:
    """Names one source file sees: its own items and those of the headers it includes."""

    def __init__(self, reader: SourceReader, path: str, content: Iterable[Item]) -> None:
        self.reader = reader
        self.seen: dict[str, frozenset[str]] = {}
        #: Macros the file itself takes back.
        self.dropped: set[str] = set()
        self.own: dict[str, list[Item]] = defaultdict(list)
        for item in content:
            if item.kind == "include" and (found := reader.resolve(item.name, path)):
                reader.close(found, item.targets, self.seen)
            elif item.space == "name":
                self.own[item.name].append(item)

    def macros(self, name: str) -> list[Item]:
        """Definitions of a macro in the headers, for the targets that still have it."""
        if name in self.dropped:
            return []
        found = [
            item.for_targets(here)
            for path, on in self.seen.items()
            for item in self.reader.index(path).get(("define", name), ())
            if (here := item.targets & on)
        ]
        # A header that takes the macro back ends it for all files behind.
        gone = _targets(
            item for path in self.seen for item in self.reader.index(path).get(("undef", name), ())
        )
        return [item for item in found if item.targets - gone] if gone else found

    def declares(self, name: str, targets: frozenset[str]) -> bool:
        """Whether every one of *targets* sees a declaration of the name."""
        found = _targets(self.own.get(name, ()))
        for path, on in self.seen.items():
            if targets <= found:
                return True
            for item in self.reader.index(path).get(("name", name), ()):
                found |= item.targets & on
        return targets <= found


def _targets(items: Iterable[Item]) -> frozenset[str]:
    return frozenset[str]().union(*(item.targets for item in items))


def _by_hand(item: Item) -> bool:
    """Whether a library header replaces this declaration."""
    return item.kind == "proto" and item.name in _LIBRARY


class UnitMerge:
    """Merges the files of one unit."""

    def __init__(
        self,
        reader: SourceReader,
        unit: str,
        functions: Sequence[Function],
        *,
        rows: Mapping[tuple[str, str], frozenset[str]],
        defines: Mapping[str, Mapping[str, str]],
        variables: Sequence[Definition] = (),
    ) -> None:
        """Merge *functions*, which are in native order, into the project file *unit*.

        *rows* holds the targets of every function row by file and name; a file is compiled for
        the targets that have a row in it.
        """
        self.reader = reader
        self.unit = unit
        self.functions = functions
        self.rows = rows
        self.variables = variables
        self.files = list(dict.fromkeys(function.path for function in functions))
        self.notes: set[Note] = set()
        #: Functions of the merged files that no longer have a body for some target.
        self.lost: list[Function] = []
        #: Functions that the unit's own file keeps although they belong elsewhere.
        self.guests: list[str] = []
        self._rank = {(f.path, f.name): index for index, f in enumerate(functions)}
        self._compiled = {
            path: frozenset[str]().union(*(on for (file, _), on in rows.items() if file == path))
            for path in self.files
        }
        self.domain = frozenset[str]().union(*self._compiled.values())
        self._conditions = Conditions(defines)
        self._wanted = {variable.name for variable in variables}
        self._definitions: dict[str, list[Item]] = defaultdict(list)
        self._known = _Known()
        self._headers: list[Item] = []
        #: Macros of headers that hold for some files only, and the files that had them.
        self._removed: dict[str, frozenset[str]] = {}
        self._wrapped: dict[str, list[Item]] = defaultdict(list)
        self._helpers: dict[str, list[tuple[str, frozenset[str]]]] = defaultdict(list)
        self._written: dict[tuple[str, str], frozenset[str]] = defaultdict(frozenset)
        self._top: dict[str, list[Item]] = {"define": [], "type": [], "name": []}
        self._blocks: list[tuple[int, int, str, frozenset[str]]] = []
        #: Functions whose text waits until the declarations of all files are known.
        self._later: list[tuple[int, Item, list[Item], _Local, list[Item], list[str]]] = []
        self._views: dict[str, _FileView] = {}
        #: Macros the files define, and the files that use a word outside macros.
        self._macros: dict[str, list[tuple[str, Item]]] = defaultdict(list)
        self._users: dict[str, set[str]] = defaultdict(set)

    def _note(self, kind: str, name: str, text: str) -> None:
        self.notes.add(Note(kind, name, text))

    def run(self) -> str:
        """Return the text of the unit."""
        items = {
            path: [
                item.for_targets(here)
                for item in self.reader.items(path)
                if (here := item.targets & self._compiled[path])
            ]
            for path in self.files
        }
        self._order_headers(items)
        seen: dict[str, frozenset[str]] = {}
        for header in self._headers:
            if path := self.reader.resolve(header.name, self.unit):
                self._scan(path, header.targets, self._known, seen)
        self._header_macros(items)
        # The definitions of the unit are the first word about its own functions.
        for path, content in items.items():
            for item in content:
                if item.kind == "func" and (
                    (path, item.name) in self._rank
                    or (path == self.unit and (path, item.name) in self.rows)
                ):
                    self._define(item)
        self._collect_variables(items)
        for path, content in items.items():
            for item in content:
                if item.kind == "define":
                    self._macros[item.name].append((path, item))
                else:
                    for word in identifiers(item.text):
                        self._users[word].add(path)
        for path, content in items.items():
            self._file(path, content, items)
        for variable in self.variables:
            self._define_declared(variable)
        for waiting in self._later:
            self._place(*waiting)
        self._forward(items)
        for function in self.functions:
            if lost := function.targets - self._written[function.path, function.name]:
                self.lost.append(replace(function, targets=lost))
        return self._write()

    # -- headers

    def _scan(
        self,
        path: str,
        targets: frozenset[str],
        known: _Known,
        seen: dict[str, frozenset[str]],
    ) -> None:
        """Collect the names a header and everything it includes declare."""
        targets -= seen.get(path, frozenset())
        if not targets:
            return
        seen[path] = seen.get(path, frozenset()) | targets
        for item in self.reader.items(path):
            here = item.targets & targets
            if not here:
                continue
            if item.kind == "include":
                if inner := self.reader.resolve(item.name, path):
                    self._scan(inner, here, known, seen)
            elif item.kind == "undef":
                for old in known.get("define", item.name, here):
                    old.targets -= here
            else:
                known.add(item.for_targets(here))

    def _spell(self, path: str) -> str:
        """Include line for a project file: the shortest way over the include folders."""
        full = (self.reader.root / path).resolve()
        ways = [
            full.relative_to(folder.resolve()).as_posix()
            for folder in self.reader.folders
            if full.is_relative_to(folder.resolve())
        ]
        if not ways:
            start = (self.reader.root / self.unit).parent.resolve()
            return f'"{full.relative_to(start, walk_up=True).as_posix()}"'
        return f'"{max(ways, key=len)}"'

    def _order_headers(self, items: Mapping[str, list[Item]]) -> None:
        """Take every include once, in an order that respects the order of each file."""
        targets: dict[str, frozenset[str]] = {}
        after: dict[str, set[str]] = defaultdict(set)
        for path, content in items.items():
            line: list[str] = []
            for item in content:
                if _by_hand(item):
                    header = _LIBRARY[item.name]
                    targets[header] = targets.get(header, frozenset()) | item.targets
                if item.kind != "include":
                    continue
                name = item.name
                if found := self.reader.resolve(name, path):
                    if found == self.unit:
                        continue
                    name = self._spell(found)
                    if not found.lower().endswith(".h"):
                        self._note("include", name, f"{path} includes a file that is no header")
                targets[name] = targets.get(name, frozenset()) | item.targets
                for earlier in line:
                    if earlier != name and name not in after[earlier]:
                        after[name].add(earlier)
                line.append(name)
        left = list(targets)
        while left:
            waiting = set(left)
            ready = [name for name in left if not after[name] & waiting] or left[:1]
            pick = next((name for name in ready if name.startswith("<")), ready[0])
            left.remove(pick)
            self._headers.append(Item("include", pick, f"#include {pick}", targets[pick]))

    def _header_macros(self, items: Mapping[str, list[Item]]) -> None:
        """Find macros of a header that would replace names of a file that did not include it."""
        macros = {name for space, name in self._known.table if space == "define"}
        for path, content in items.items():
            view = self._views[path] = _FileView(self.reader, path, content)
            words = frozenset[str]().union(
                *(identifiers(item.text) for item in content if item.kind != "include")
            )
            for name in sorted(words & macros):
                mine = [i.kind for i in content if i.name == name]
                origin = self._known.table["define", name]
                same = _targets(view.macros(name)) >= _targets(origin) & self._compiled[path]
                if "define" in mine or ("undef" not in mine and same):
                    continue
                if "undef" in mine:
                    view.dropped.add(name)
                self._removed[name] = _targets(origin)
                self._note("header-macro", name, f"{path} uses the name without {origin[0].path}")
        for name in self._removed:
            for path, view in self._views.items():
                self._wrapped[path] += view.macros(name)
            self._known.table.pop(("define", name))

    # -- declarations

    def _define(self, item: Item) -> None:
        for old in self._known.find(item):
            if old.sig and item.sig and not compatible(old.sig, item.sig):
                text = f"defined as {item.sig}, {old.path} declares {old.sig}"
                self._note("definition", item.name, text)
                return
            if old.kind == "proto":
                return
        if item.sig:
            self._known.add(item)

    def _covered(self, item: Item) -> bool:
        same = [o for o in self._known.find(item) if squeeze(o.text) == squeeze(item.text)]
        return bool(same) and _targets(same) >= item.targets

    def _keep(self, item: Item) -> None:
        """Put a declaration at the top of the unit, once."""
        self._known.add(item)
        for old in self._top[item.space]:
            if (old.kind, old.name) == (item.kind, item.name) and squeeze(old.text) == squeeze(
                item.text
            ):
                old.targets |= item.targets
                return
        self._top[item.space].append(item)

    def _prototype(self, item: Item, local: _Local) -> None:
        assert item.sig is not None
        found = [o for o in self._known.find(item) if o.sig]
        clash = [o for o in found if o.sig and not compatible(o.sig, item.sig)]
        if clash and clash[0].sig:
            used = clash[0].sig
            here = item.targets & _targets(clash)
            if here == self._compiled[item.path]:
                local.calls[item.name] = (item.sig, used)
            else:
                cast = f"(({item.sig.returns}(*)({', '.join(item.sig.params)})) {item.name})"
                self._local_macro(item, cast, here, local)
            text = f"{item.sig} in {item.path}, {used} in {clash[0].path}"
            self._note("prototype", item.name, text)
            if missing := item.targets - _targets(found):
                self._keep(item.for_targets(missing))
            return
        full = [o for o in found if o.sig and (o.sig.params or not item.sig.params)]
        declared = any(o.path.lower().endswith(".h") for o in found) or any(
            old is o for old in self._top["name"] for o in full
        )
        if not (declared and full and _targets(found) >= item.targets):
            self._keep(item)

    def _variable(self, item: Item, local: _Local) -> None:
        found = self._known.find(item)
        clash = [o for o in found if o.sig or not _same_variable(o.type, item.type)]
        if clash:
            other = clash[0]
            here = item.targets & _targets(clash)
            if other.sig:
                text = f"variable in {item.path}, function in {other.path}"
            else:
                text = f"{item.type} in {item.path}, {other.type} in {other.path}"
                if here == self._compiled[item.path]:
                    local.variables[item.name] = (item.type, other.type)
                else:
                    cast = _cast_variable(item.name, item.type, other.type)
                    self._local_macro(item, cast, here, local)
            self._note("variable", item.name, text)
        if missing := item.targets - _targets(found):
            self._keep(item.for_targets(missing) if clash else item)

    @staticmethod
    def _local_macro(item: Item, text: str, targets: frozenset[str], local: _Local) -> None:
        """Let the name stand for a cast of itself, around the functions of one file."""
        define = f"#define {item.name} {text}"
        local.macros.append(Item("define", item.name, define, targets, path=item.path))

    # -- variables

    def _collect_variables(self, items: Mapping[str, list[Item]]) -> None:
        """Take the definitions the plan places out of their files."""
        for content in items.values():
            for item in content:
                if item.kind == "data" and item.name in self._wanted:
                    self._add_definition(item)
        for variable in self.variables:
            for item in variable.items:
                here = item.for_targets(item.targets & self.domain)
                if here.targets:
                    self._add_definition(here)
                    self._import_types(here)
        # A definition in one file is the declaration of all others.
        for path, content in items.items():
            for item in content:
                if item.kind != "data" or item.name in self._wanted:
                    continue
                if any(
                    other.name == item.name and other.kind in {"extern", "data"}
                    for file, others in items.items()
                    if file != path
                    for other in others
                ):
                    self._keep(item)

    def _define_declared(self, variable: Definition) -> None:
        """Define a variable by its declaration for every target that has no definition yet."""
        if variable.value is None:
            return
        done = _targets(self._definitions[variable.name])
        known = self._known.get("name", variable.name, self.domain)
        by_text: dict[str, list[str]] = defaultdict(list)
        kinds: dict[str, str] = {}
        problem = ""
        for target in sorted(self.domain - done):
            found = next((i for i in known if i.kind == "extern" and target in i.targets), None)
            try:
                text, kind = self._declared_text(variable, found, target)
            except ValueError as exc:
                problem = str(exc)
                continue
            if text:
                by_text[text].append(target)
                kinds[text] = kind
        for text, targets in by_text.items():
            self._definitions[variable.name].append(
                Item("data", variable.name, text, frozenset(targets), type=kinds[text])
            )
        if problem:
            self._note("undefined", variable.name, problem)

    @staticmethod
    def _declared_text(variable: Definition, found: Item | None, target: str) -> tuple[str, str]:
        """Definition and type for one target; empty when the target does not have the variable."""
        assert variable.value is not None
        kind = found.type if found else variable.type
        if not re.fullmatch(r"[\w\s*]+(?:\[[^\]]*\])*", kind):
            raise ValueError("no source of the unit declares it")
        base, bracket, rest = kind.partition("[")
        if bracket and rest.startswith("]"):
            same, _, bounds = variable.type.partition("[")
            if plain(same) == plain(base) and bounds and not bounds.startswith("]"):
                rest = bounds
            else:
                rest = f"{variable.size // element_size(kind)}{rest}"
            kind = f"{base}[{rest}"
        values = variable.value(kind)
        if target not in values:
            return "", kind
        value = values[target]
        const = "const " if found and re.match(r"extern\s+const\b", found.text) else ""
        head = f"{const}{base.strip()} {variable.name}{bracket}{rest}"
        return f"{head} = {value};" if value else f"{head};", kind

    def _add_definition(self, item: Item) -> None:
        """Take a definition unless a header of the unit declares the name with another type."""
        clash = [
            other
            for other in self._known.find(item)
            if other.kind == "extern" and not _same_variable(other.type, item.type)
        ]
        if clash:
            text = f"{item.type} in {item.path}, {clash[0].type} in {clash[0].path}"
            self._note("variable", item.name, text)
            item = item.for_targets(item.targets - _targets(clash))
        for old in self._definitions[item.name]:
            if squeeze(old.text) == squeeze(item.text):
                old.targets |= item.targets
                return
            if common := old.targets & item.targets:
                text = f"two definitions for {', '.join(sorted(common))}: {old.path}, {item.path}"
                self._note("duplicate", item.name, text)
                item = item.for_targets(item.targets - common)
        if item.targets:
            self._definitions[item.name].append(item)
            self._known.add(item)

    def _import_types(self, item: Item) -> None:
        """Bring the types of a definition from another file along."""
        words = identifiers(item.text) - {item.name}
        missing = {
            word
            for word in words
            if not any(self._known.get(space, word, item.targets) for space in ("type", "define"))
            and not any(
                self._known.get("type", f"{tag} {word}", item.targets)
                for tag in ("struct", "union", "enum")
            )
        }
        for other in self.reader.items(item.path):
            here = other.targets & item.targets
            if not missing or not here:
                continue
            if (
                other.kind in {"type", "define"}
                and other.name.split()[-1:]
                and (other.name.split()[-1] in missing)
            ):
                self._keep(other.for_targets(here))
            elif other.kind == "include" and (found := self.reader.resolve(other.name, item.path)):
                inner = _Known()
                self._scan(found, here, inner, {})
                names = {name.rpartition(" ")[2] for space, name in inner.table if space != "name"}
                if names & missing:
                    self._add_header(self._spell(found), here)
                    missing -= names

    def _add_header(self, name: str, targets: frozenset[str]) -> None:
        for header in self._headers:
            if header.name == name:
                header.targets |= targets
                return
        self._headers.append(Item("include", name, f"#include {name}", targets))
        if path := self.reader.resolve(name, self.unit):
            self._scan(path, targets, self._known, {})

    # -- one file

    def _file(self, path: str, content: list[Item], items: Mapping[str, list[Item]]) -> None:
        suffix = next(i.name for i in content if (path, i.name) in self._rank)
        others = [item for file, more in items.items() if file != path for item in more]
        names, scoped = self._clashes(path, content, suffix)
        local = _Local(view=self._views[path])
        optimize: list[str] = []
        pending: list[Item] = []
        last = 0
        for item in content:
            if any(item is macro for macro in scoped) or item.kind == "include":
                continue
            if item.kind == "undef" and (
                any(macro.name == item.name for macro in scoped) or self._idle(item, content)
            ):
                continue
            item = _renamed(item, names)
            match item.kind:
                case "type" | "define":
                    if not self._covered(item):
                        self._keep(item)
                case "proto":
                    if not _by_hand(item):
                        self._prototype(item, local)
                case "extern":
                    self._variable(item, local)
                case "pragma" if "intrinsic" in item.text:
                    self._note("pragma", "intrinsic", f"{path}: dropped, /O2 has it")
                case "pragma" if match := _OPTIMIZE.search(item.text):
                    if match.groups() == ("", "on"):
                        optimize.clear()
                    else:
                        optimize.append(item.text)
                case "func":
                    rank = self._rank.get((path, item.name))
                    if rank is None and (path, item.name) in self.rows:
                        if path != self.unit:
                            pending.clear()
                            continue
                        # The unit replaces this file, so its other functions stay in it.
                        self.guests.append(item.name)
                        rank = last
                    if rank is None:
                        self._helper(item, pending)
                        continue
                    last = rank
                    self._later.append((rank, item, pending, local, scoped, optimize.copy()))
                    pending = []
                case "comment":
                    self._note("comment", path, f"at the end of the file: {squeeze(item.text)}")
                case "data" if item.name in self._wanted or self._declared(item, others):
                    pass
                case kind:
                    if kind != "data":
                        self._note(kind, item.name, f"{path}: kept in place: {item.text[:60]!r}")
                    else:
                        self._known.add(item)
                    pending.append(item)
        for part in pending:
            self._note("rest", part.name, f"{path}: nothing follows it: {part.text[:60]!r}")
            text = "\n".join([*part.lead, part.text])
            self._blocks.append((len(self.functions), len(self._blocks), text, part.targets))

    def _declared(self, item: Item, others: Sequence[Item]) -> bool:
        """Whether a variable without a place in the plan already stands at the top."""
        if self._covered(item):
            return True
        shared = any(o.kind in {"extern", "data"} and o.name == item.name for o in others)
        if shared or self._known.find(item):
            self._keep(item)
            return True
        return False

    def _helper(self, item: Item, pending: list[Item]) -> None:
        """A function without a row stands once in front of its first user."""
        text = squeeze(item.text)
        held = [on for known, on in self._helpers[item.name] if known == text]
        if not held or not frozenset[str]().union(*held) >= item.targets:
            self._helpers[item.name].append((text, item.targets))
            pending.append(item)

    def _clashes(
        self, path: str, content: list[Item], suffix: str
    ) -> tuple[dict[str, str], list[Item]]:
        """New names for what differs from another file, and macros for its functions only."""
        names: dict[str, str] = {}
        scoped = list(self._wrapped[path])
        for item in content:
            if item.kind == "func" and (path, item.name) not in self.rows:
                held = self._helpers[item.name]
                differs = any(on & item.targets and text != squeeze(item.text) for text, on in held)
                if differs or any(file != path and name == item.name for file, name in self._rank):
                    names[item.name] = f"{item.name}_{suffix}"
                    text = f"{path} has another body; written as {names[item.name]}"
                    self._note("helper", item.name, text)
            if item.kind not in {"type", "define"}:
                continue
            text = squeeze(item.text)
            found = self._known.find(item)
            clash = [o for o in found if squeeze(o.text) != text or o.pack != item.pack]
            if item.kind == "define":
                if any(squeeze(o.text) == text for o in found):
                    continue
                if not clash:
                    macros = self._macros[item.name]
                    same = {squeeze(o.text) for file, o in macros if file != path}
                    used = bool(self._users[item.name] - {path})
                    if not used or same == {text}:
                        continue
                scoped.append(item)
                origin = clash[0].path if clash else "names in other files"
                self._note("macro", item.name, f"{path} differs from {origin}")
            elif clash:
                bare = item.name.split()[-1]
                tag = item.name.startswith(("struct ", "union "))
                names[item.name if tag else bare] = f"{bare}_{suffix}"
                text = f"{path} differs from {clash[0].path}; written as {bare}_{suffix}"
                self._note("type", item.name, text)
        return names, scoped

    def _idle(self, undef: Item, content: list[Item]) -> bool:
        """Whether the unit needs no such line: the macro is set again or used no more."""
        if undef.name in self._removed:
            return True
        known = self._known.get("define", undef.name, undef.targets)
        place = next(index for index, item in enumerate(content) if item is undef)
        for item in content[place + 1 :]:
            if item.kind == "define" and item.name == undef.name:
                return all(squeeze(old.text) == squeeze(item.text) for old in known)
            if item.kind != "undef" and undef.name in identifiers(item.text):
                return False
        return True

    def _place(
        self,
        rank: int,
        item: Item,
        pending: list[Item],
        local: _Local,
        scoped: list[Item],
        optimize: list[str],
    ) -> None:
        """Write a function with everything that has to stand directly in front of it."""
        self._written[item.path, item.name] |= item.targets
        scoped = [*scoped, *local.macros]
        for part in pending:
            body = part.text
            if part.kind == "func":
                body = _Rewriter(part, local, self._known, self.notes).run()
            text = "\n".join([*part.lead, body])
            self._blocks.append((rank, len(self._blocks), text, part.targets))
        text = _Rewriter(item, local, self._known, self.notes).run()
        head, tail = self._around(text, scoped)
        if optimize:
            head = "\n".join(optimize) + "\n" + head
            tail += '\n#pragma optimize("", on)'
        text = head + "\n".join([*item.lead, text]) + tail
        self._blocks.append((rank, len(self._blocks), text, item.targets))

    def _around(self, text: str, scoped: list[Item]) -> tuple[str, str]:
        """Lines that set and restore the macros only this file has, as far as *text* uses them."""
        words = identifiers(text)
        used: list[Item] = []
        while more := [m for m in scoped if m.name in words and not any(m is u for u in used)]:
            used += more
            words = words.union(*(identifiers(macro.text) for macro in more))
        head = tail = ""
        for macro in (m for m in scoped if any(m is u for u in used)):
            test = self._conditions.select(macro.targets, self.domain)
            hidden = self._known.get("define", macro.name, macro.targets)
            undo = [f"#undef {macro.name}"]
            lines = [*undo * bool(hidden), *macro.lead, macro.text]
            back = [*undo, *(old.text for old in hidden[:1])]
            if test:
                lines, back = ([f"#if {test}", *block, "#endif"] for block in (lines, back))
            head += "\n".join(lines) + "\n"
            tail = "\n" + "\n".join(back) + tail
        return head, tail

    def _forward(self, items: Mapping[str, list[Item]]) -> None:
        """Declare the functions used above their definition that nothing else declares."""
        first: dict[str, int] = {}
        for found in self._definitions.values():
            for item in found:
                first.update(dict.fromkeys(identifiers(item.text), -1))
        own = [
            (self._rank[path, item.name], item)
            for path, content in items.items()
            for item in content
            if item.kind == "func" and (path, item.name) in self._rank
        ]
        for rank, item in own:
            for word in identifiers(item.text):
                first[word] = min(rank, first.get(word, rank))
        for rank, item in sorted(own, key=lambda pair: pair[0]):
            if first.get(item.name, rank) >= rank:
                continue
            known = self._known.get("name", item.name, item.targets)
            if _targets(o for o in known if o.kind == "proto") >= item.targets:
                continue
            code = item.text.encode("utf-8", "surrogateescape")
            head = code[: item.body - item.start].decode("utf-8", "surrogateescape")
            text = re.sub(r"\s+", " ", strip_comments(head)).strip()
            self._keep(Item("proto", item.name, f"{text};", item.targets, sig=item.sig))

    # -- output

    def _write(self) -> str:
        out: list[str] = []
        guard = ""

        def emit(text: str, targets: frozenset[str], *, gap: bool) -> None:
            nonlocal guard
            wanted = self._conditions.select(targets, self.domain)
            if wanted != guard:
                if guard:
                    out.append("#endif")
                if wanted:
                    out.append(("\n" if out and out[-1] else "") + f"#if {wanted}")
                guard = wanted
            out.append(text + ("\n" if gap else ""))

        def close(*, gap: bool = True) -> None:
            nonlocal guard
            if guard:
                out.append("#endif")
            guard = ""
            if gap and out and out[-1]:
                out.append("")

        # The order of the includes is part of the result.
        out.append("/* clang-format off */")
        for header in self._headers:
            emit(header.text, header.targets, gap=False)
        close(gap=False)
        for name, targets in self._removed.items():
            emit(f"#undef {name}", targets, gap=False)
        close(gap=False)
        out.append("/* clang-format on */\n")
        for space in ("define", "type", "name"):
            pack = ""
            for item in self._top[space]:
                if space == "type" and item.pack != pack:
                    close(gap=False)
                    if pack:
                        out.append("#pragma pack(pop)")
                    if item.pack:
                        out.append(f"#pragma pack(push, {item.pack})")
                    pack = item.pack
                emit("\n".join([*item.lead, item.text]), item.targets, gap=space == "type")
            close()
            if pack:
                out.append("#pragma pack(pop)\n")
        for variable in self.variables:
            for item in self._definitions[variable.name]:
                text = "\n".join([*item.lead, in_section(item.text, item.type, variable.section)])
                emit(text, item.targets, gap=False)
        close()
        for _rank, _place, text, targets in sorted(self._blocks, key=lambda block: block[:2]):
            emit(text, targets, gap=True)
        close()
        return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).rstrip("\n") + "\n"


def in_section(text: str, kind: str, section: str) -> str:
    """Definition of a variable that CL puts into *section*, as far as the initialiser decides."""
    if section == "COMMON" and _ZERO.search(text):
        return re.sub(r"^static\s+", "", _ZERO.sub(";", text))
    if section == ".bss" and "=" not in text and not text.startswith("static"):
        return (
            f"{text.rstrip().rstrip(';')} = {'{0}' if '[' in kind or not _scalar(kind) else '0'};"
        )
    return text


def _scalar(kind: str) -> bool:
    return (
        kind.endswith("*")
        or register_class(kind) != "word"
        or plain(kind)
        in {
            "int",
            "uint",
            "long",
            "unsignedlong",
            "DWORD",
            "BOOL",
            "UINT",
            "LONG",
            "HANDLE",
            "HWND",
        }
    )


def _renamed(item: Item, names: Mapping[str, str]) -> Item:
    """The item with the new names of its file."""
    if not names:
        return item

    def fixed(text: str) -> str:
        for old, new in names.items():
            text = rename_word(text, old, new)
        return text

    name = item.name
    if item.kind in {"type", "define", "func"}:
        name = names.get(name, names.get(name.split()[-1] if name.split() else name, name))
        if " " in item.name and " " not in name:
            name = f"{item.name.split()[0]} {name}"
    sig = item.sig and Signature(
        item.sig.name, fixed(item.sig.returns), tuple(map(fixed, item.sig.params))
    )
    return replace(item, name=name, text=fixed(item.text), sig=sig, type=fixed(item.type))
