"""Top-level items of a project C file, each with the targets it is compiled for."""

from __future__ import annotations

import functools
import hashlib
import itertools
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import override
lazy from collections.abc import Iterable, Mapping, Sequence
lazy from typing import Any

from rebrew.c_syntax.conditionals import compiled_view, conditional_regions
from rebrew.c_syntax.parser import parse_c_source
from rebrew.source.layout import mask_for_parse

#: Literals and comments.
TOKENS = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])+\'|/\*.*?\*/|//[^\n]*', re.DOTALL)
_TOKENS_B = re.compile(TOKENS.pattern.encode(), re.DOTALL)
_LEADING = re.compile(rb"(?:__declspec\s*\(\s*\w+(?:\s*\([^)]*\))?\s*\)|\w+|\s+)+")
#: A blank between two operators that would be another one without it: ``+ ++``, ``/ *``.
_APART = re.compile(
    r"(?<=([+\-&|<>])) (?=\1)|(?<=-) (?=>)|(?<=/) (?=\*)|(?<=[+\-*/%&|^!<>=]) (?==)"
)
_CONVENTION = re.compile(r"\b(?:__stdcall|__fastcall|WINAPI|CALLBACK)\b")
_WORD = re.compile(r"\b[A-Za-z_]\w*")
_ENCODING = {"encoding": "utf-8", "errors": "surrogateescape"}
#: Macros of compilers that build no target of the layout model.
_OTHER_COMPILERS = frozenset({"__cplusplus", "__clang__", "__GNUC__"})
_TESTED = re.compile(rb"^[ \t]*#[ \t]*(?:if|ifdef|ifndef|elif)\b(.*)", re.MULTILINE)
_DEFINED = re.compile(rb"^[ \t]*#[ \t]*define[ \t]+(\w+)", re.MULTILINE)
_TAGS = frozenset({"struct", "union", "enum"})
#: Item kinds that name a function or a variable.
NAMES = frozenset({"func", "proto", "extern", "data"})


@dataclass(frozen=True, slots=True)
class Signature:
    """Types of a function; ``()`` is an empty list and ``("void",)`` no parameters."""

    name: str
    returns: str
    params: tuple[str, ...]
    #: ``__stdcall`` or another word in front of the name; empty for ``__cdecl``.
    convention: str = ""

    @override
    def __str__(self) -> str:
        """Types alone, as a message shows them."""
        return f"{self.returns}({', '.join(self.params)})"

    def declaration(self) -> str:
        """Prototype with these types."""
        return f"{self.returns} {self.name}({', '.join(self.params)});"


@dataclass(slots=True)
class Item:
    """One include, macro, type, declaration or definition of a file.

    *kind* is ``include``, ``define``, ``undef``, ``pragma``, ``type``, ``proto``, ``extern``,
    ``data``, ``func``, ``comment`` or ``raw`` for anything else.
    """

    kind: str
    name: str
    text: str
    targets: frozenset[str]
    lead: list[str] = field(default_factory=list)
    sig: Signature | None = None
    #: Offset of the comments in front, else *start*.
    top: int = 0
    start: int = 0
    end: int = 0
    #: Offset of the function body.
    body: int = 0
    path: str = ""
    #: Argument of the ``#pragma pack`` in force.
    pack: str = ""
    #: Type of a variable, with the dimensions of an array behind it.
    type: str = ""
    #: Functions a piece of raw text defines, or every variable of one definition.
    inside: tuple[str, ...] = ()

    @property
    def space(self) -> str:
        """Name space: functions and variables share one."""
        return "name" if self.kind in NAMES else self.kind

    def for_targets(self, targets: frozenset[str]) -> Item:
        """The same item for other targets."""
        # Called for every item of every header: replace() takes ten times the cycles.
        return Item(
            self.kind,
            self.name,
            self.text,
            targets,
            self.lead,
            self.sig,
            self.top,
            self.start,
            self.end,
            self.body,
            self.path,
            self.pack,
            self.type,
            self.inside,
        )


def strip_comments(text: str) -> str:
    """Put a blank in place of each comment; a ``/*`` inside a string is text."""
    return TOKENS.sub(lambda match: " " if match[0][0] == "/" else match[0], text)


@functools.cache
def squeeze(text: str) -> str:
    """Text without comments and layout, for comparison."""
    text = strip_comments(text)
    literals = iter(TOKENS.findall(text))
    text = re.sub(r"\s+", " ", TOKENS.sub('""', text)).strip()
    text = re.sub(r" ?([^\w\s\"'\0]) ?", r"\1", _APART.sub("\0", text)).replace("\0", " ")
    return re.sub(r'""', lambda _: next(literals), text)


@functools.cache
def identifiers(text: str) -> frozenset[str]:
    """Names in *text* outside comments and literals."""
    return frozenset(_WORD.findall(TOKENS.sub(" ", text)))


def parse_tree(source: bytes) -> Any:
    """Root node of *source* with everything the C grammar does not know blanked."""
    # The grammar ends the body of a macro at /*, even inside a string.
    source = _TOKENS_B.sub(
        lambda m: m[0] if m[0][:1] == b"/" else m[0].replace(b"/*", b"  "), source
    )
    return parse_c_source(mask_for_parse(source))[0].root_node


def declared_name(node: Any) -> str:
    """Name a declarator declares."""
    while node is not None and node.type not in {
        "identifier",
        "type_identifier",
        "field_identifier",
    }:
        node = node.child_by_field_name("declarator") or next(
            (
                child
                for child in node.children
                if child.type.endswith("declarator")
                or child.type in {"identifier", "type_identifier"}
            ),
            None,
        )
    return node.text.decode(**_ENCODING) if node is not None else ""


def _type_text(node: Any, declarator: Any) -> str:
    skipped = {"storage_class_specifier", "comment", "type_qualifier", ";", ",", "="}
    words = [
        child.text.decode(**_ENCODING)
        for child in node.children
        if child.type not in skipped
        and (declarator is None or child.end_byte <= declarator.start_byte)
    ]
    return re.sub(r"\s+", " ", " ".join(words)).strip()


def _parameter_type(param: Any) -> str:
    if param.type == "variadic_parameter":
        return "..."
    inner = param.child_by_field_name("declarator")
    text = _type_text(param, inner)
    depth = 0
    while inner is not None and "declarator" in inner.type:
        if inner.type in {"function_declarator", "abstract_function_declarator"}:
            text += "()"
        elif "parenthesized" not in inner.type:
            depth += 1
        inner = inner.child_by_field_name("declarator") or next(
            (child for child in inner.named_children if child.type.endswith("declarator")), None
        )
    return text + "*" * depth


def signature(node: Any) -> Signature | None:
    """Name, result and parameter types of a prototype or a definition."""
    outer = declarator = node.child_by_field_name("declarator")
    stars = ""
    while declarator is not None and declarator.type == "pointer_declarator":
        stars += "*"
        declarator = declarator.child_by_field_name("declarator")
    if declarator is None or declarator.type != "function_declarator":
        return None
    if declarator.child_by_field_name("declarator").type != "identifier":
        return None
    given = declarator.child_by_field_name("parameters").named_children
    params = tuple(_parameter_type(param) for param in given if param.type != "comment")
    return Signature(declared_name(declarator), _type_text(node, outer) + stars, params)


def variable_type(node: Any, declarator: Any) -> str:
    text = _type_text(node, node.child_by_field_name("declarator"))
    suffix = ""
    while declarator is not None and declarator.type != "identifier":
        if declarator.type == "pointer_declarator":
            text += "*"
        elif declarator.type == "array_declarator":
            size = declarator.child_by_field_name("size")
            text_of_size = size.text.decode(**_ENCODING) if size is not None else ""
            suffix = f"[{text_of_size}]{suffix}"  # the outermost node is the last dimension
        elif declarator.type == "function_declarator":
            suffix = f"(){suffix}"
        declarator = declarator.child_by_field_name("declarator") or next(
            (
                child
                for child in declarator.named_children
                if child.type.endswith("declarator") or child.type == "identifier"
            ),
            None,
        )
    return text + suffix


def _first_constant(node: Any) -> Any:
    body = node.child_by_field_name("body")
    first = body.named_children[0] if body and body.named_children else None
    return first.child_by_field_name("name") if first and first.type == "enumerator" else None


class _Reader:
    """Items of one view of a file."""

    def __init__(self, path: str, source: bytes, view: bytes, targets: frozenset[str]) -> None:
        self.path = path
        self.source = source
        self.targets = targets
        self.items: list[Item] = []
        self._lead: list[str] = []
        self._top = -1
        self._packs = [""]
        self._tag = ""
        for node in parse_tree(view).children:
            self._add(node)
        self._take_conventions()
        if self._lead:
            self.items.append(
                Item(
                    "comment",
                    "",
                    "\n".join(self._lead),
                    targets,
                    top=self._top,
                    start=len(source),
                    end=len(source),
                    path=path,
                )
            )

    def _text(self, node: Any) -> str:
        return self.source[node.start_byte : node.end_byte].decode(**_ENCODING).rstrip("\n")

    def _push(self, kind: str, name: str, node: Any, text: str = "", **extra: Any) -> None:
        self.items.append(
            Item(
                kind,
                name,
                text or self._text(node),
                self.targets,
                self._lead[:],
                top=self._top if self._lead else node.start_byte,
                start=node.start_byte,
                end=node.end_byte,
                path=self.path,
                pack=self._packs[-1],
                **extra,
            )
        )
        self._lead.clear()

    def _add(self, node: Any) -> None:
        match node.type:
            case "\n" | ";":
                return
            case "comment":
                text = self._text(node)
                if "clang-format" not in text:
                    self._top = self._top if self._lead else node.start_byte
                    self._lead.append(text)
            case "preproc_include":
                path = node.child_by_field_name("path")
                self._push("include", path.text.decode(**_ENCODING), node)
            case "preproc_def" | "preproc_function_def":
                self._push("define", declared_name(node.child_by_field_name("name")), node)
            case "preproc_call":
                self._directive(node)
            case "function_definition":
                sig = signature(node)
                name = sig.name if sig else declared_name(node.child_by_field_name("declarator"))
                body = node.child_by_field_name("body").start_byte
                self._push("func", name, node, sig=sig, body=body)
            case "type_definition":
                name = declared_name(node.children_by_field_name("declarator")[0])
                self._push("type", name, node)
            case "struct_specifier" | "union_specifier" | "enum_specifier":
                # An unnamed enum goes by its first constant.
                name = node.child_by_field_name("name") or _first_constant(node)
                word = node.type.partition("_")[0]
                text = self._text(node) + ";"
                self._push("type", f"{word} {declared_name(name)}", node, text)
            case "declaration":
                self._declaration(node)
            case _:
                self._push("raw", node.type, node)

    def _directive(self, node: Any) -> None:
        line = self._text(node)
        if match := re.match(r"#\s*undef\s+(\w+)", line):
            self._push("undef", match[1], node)
            return
        match = re.match(r"#\s*pragma\s+pack\s*\((.*)\)", line)
        if match is None:
            self._push("pragma", re.sub(r"\s+", " ", line), node)
            return
        argument = match[1].replace(" ", "")
        if argument.startswith("push"):
            self._packs.append(argument.split(",")[-1] if "," in argument else self._packs[-1])
        elif not argument.startswith("pop"):
            self._packs[-1] = argument
        elif len(self._packs) > 1:
            self._packs.pop()
        else:
            self._packs = [""]

    def _declaration(self, node: Any) -> None:
        text = self._text(node)
        if sig := signature(node):
            self._push("proto", sig.name, node, sig=sig)
            return
        declarators = node.children_by_field_name("declarator")
        if declarators and declared_name(declarators[0]) in _TAGS:
            # A macro in front of ``struct x name`` splits the declaration behind the keyword.
            self._tag = f"{declared_name(declarators[0])} "
            return
        tag, self._tag = self._tag, ""
        if not declarators:
            self._push("type", squeeze(text).split("{")[0].strip(";"), node)
            return
        is_extern = text.startswith("extern")
        if len(declarators) == 1 or not is_extern:
            only = is_extern and declarators[0].type != "init_declarator"
            self._push(
                "extern" if only else "data",
                declared_name(declarators[0]),
                node,
                type=tag + variable_type(node, declarators[0]),
            )
            if len(declarators) > 1:
                self.items[-1].inside = tuple(map(declared_name, declarators))
            return
        base = self.source[node.start_byte : declarators[0].start_byte].decode(**_ENCODING)
        for declarator in declarators:
            self._push(
                "extern",
                declared_name(declarator),
                node,
                f"{base.rstrip()} {self._text(declarator)};",
                type=variable_type(node, declarator),
            )

    def _take_conventions(self) -> None:
        """Words masked in front of the first token belong to the item."""
        previous = 0
        for item in self.items:
            if item.kind in NAMES:
                line = self.source.rfind(b"\n", 0, item.start) + 1
                words = self.source[max(line, previous) : item.start]
                if words.strip() and _LEADING.fullmatch(words):
                    item.text = words.lstrip().decode(**_ENCODING) + item.text
                    item.start -= len(words.lstrip())
                    item.top = min(item.top, item.start)
                    if item.kind == "data" and words.lstrip().startswith(b"extern"):
                        item.kind = "data" if "=" in item.text else "extern"
                if item.sig and (word := _CONVENTION.search(item.text.partition(item.sig.name)[0])):
                    item.sig = replace(item.sig, convention=word[0])
            previous = item.start


class SourceReader:
    """Reads the C files of a project for all its targets and keeps the result."""

    def __init__(
        self,
        root: Path,
        defines: Mapping[str, Mapping[str, str]],
        folders: Sequence[Path] = (),
    ) -> None:
        """Read files below *root*.

        *defines* maps every target to its macros; a macro only other targets have counts as
        undefined. *folders* are searched for a quoted include behind the folder of its file.
        """
        self.root = root
        self.folders = list(folders)
        self.targets = frozenset(defines)
        self._defines = {target: dict(macros) for target, macros in defines.items()}
        names = {name for macros in defines.values() for name in macros} | _OTHER_COMPILERS
        self._undefined = {target: names - set(macros) for target, macros in defines.items()}
        #: Files that differ from the disk; None for a removed one.
        self.texts: dict[str, bytes | None] = {}
        #: SHA-256 of every file as it was read from disk.
        self.digests: dict[str, str] = {}
        self._items: dict[tuple[str, frozenset[str], bytes | None], list[Item]] = {}
        self._switches: dict[str, frozenset[str]] = {}
        self._names: dict[str, frozenset[str]] = {}
        self._system: dict[str, list[Item]] = {}
        self._index: dict[str, dict[tuple[str, str], list[Item]]] = {}
        self._includes: dict[str, list[tuple[str, frozenset[str]]]] = {}
        self._resolved: dict[tuple[str, Path], str | None] = {}

    def items(self, path: str, on: frozenset[str] = frozenset()) -> list[Item]:
        """Items of the file *path* below the root, in source order.

        *on* names switches of a header that its includer defines.
        """
        key = (path, on, self.texts.get(path))
        if key not in self._items:
            self._items[key] = self.parse(path, self.read(path), on)
        return self._items[key]

    def read(self, path: str) -> bytes:
        """Text of the file *path* below the root."""
        text = self.texts.get(path)
        if text is None:
            text = (self.root / path).read_bytes()
            self.digests[path] = hashlib.sha256(text).hexdigest()
        return text

    def exists(self, path: str) -> bool:
        """Whether the project has the file *path*."""
        return self.texts[path] is not None if path in self.texts else (self.root / path).is_file()

    def put(self, path: str, text: bytes | None) -> None:
        """Give the file *path* a new text without writing it; None removes the file."""
        if self.exists(path) != (text is not None):
            self._resolved.clear()
            self._includes.clear()
        self.texts[path] = text
        self._forget(path)

    def reset(self) -> None:
        """Take every file as it is on disk."""
        self._resolved.clear()
        self._includes.clear()
        for path in self.texts:
            self._forget(path)
        self.texts.clear()

    def _forget(self, path: str) -> None:
        for cache in (self._names, self._system, self._index, self._includes):
            cache.pop(path, None)

    @functools.cached_property
    def _header_macros(self) -> frozenset[str]:
        """Every macro some header of the include folders defines."""
        homes = [folder for folder in self.folders if folder.is_relative_to(self.root)]
        files = {file for home in homes for file in home.rglob("*.h")}
        return frozenset(
            name.decode("latin-1") for file in files for name in _DEFINED.findall(file.read_bytes())
        )

    def switches(self, path: str) -> frozenset[str]:
        """Macros a header tests that no header defines: its includer turns them on."""
        if path not in self._switches:
            raw = (self.root / path).read_bytes() if path.lower().endswith(".h") else b""
            tests = b" ".join(_TESTED.findall(raw)).decode("latin-1")
            names = {name for name in _WORD.findall(tests) if name != "defined" and name[0] != "_"}
            known = {name for macros in self._defines.values() for name in macros}
            self._switches[path] = (
                frozenset(names - known) - self._header_macros if names else frozenset()
            )
        return self._switches[path]

    def index(self, path: str) -> dict[tuple[str, str], list[Item]]:
        """Items of the file *path* by name space and name."""
        if path not in self._index:
            table = self._index[path] = {}
            for item in self.items(path):
                table.setdefault((item.space, item.name), []).append(item)
        return self._index[path]

    def views(self, code: bytes) -> dict[str, bytes]:
        """Every target's view of a piece of C with the branches it skips blank; empty if alike."""
        if not re.search(rb"^[ \t]*#[ \t]*if", code, re.MULTILINE):
            return {}
        return {
            target: compiled_view(code, self._defines[target], self._undefined[target])[0]
            for target in sorted(self.targets)
        }

    def names(self, path: str) -> frozenset[str]:
        """Every name the file declares; a structure goes by its tag."""
        if path not in self._names:
            self._names[path] = frozenset(item.name.rpartition(" ")[2] for item in self.items(path))
        return self._names[path]

    def system(self, path: str, targets: frozenset[str]) -> list[Item]:
        """Lines of a project file that include a system header, for some *targets*."""
        if path not in self._system:
            self._system[path] = [
                item
                for item in self.items(path)
                if item.kind == "include" and item.name.startswith("<")
            ]
        return [
            item.for_targets(here)
            for item in self._system[path]
            if (here := item.targets & targets)
        ]

    def close(self, path: str, targets: frozenset[str], seen: dict[str, frozenset[str]]) -> None:
        """Add the file *path* and every project file it includes to *seen*, with its targets."""
        old = seen.get(path, frozenset())
        if targets <= old:
            return
        seen[path] = old | targets
        if path not in self._includes:
            self._includes[path] = [
                (inner, item.targets)
                for item in self.items(path)
                if item.kind == "include" and (inner := self.resolve(item.name, path))
            ]
        for inner, on in self._includes[path]:
            if here := on & targets - old:
                self.close(inner, here, seen)

    def parse(self, path: str, source: bytes, on: frozenset[str] = frozenset()) -> list[Item]:
        """Items of *source* in order, each with the targets that compile it."""
        source = source.replace(b"\r\n", b"\n")
        switched = dict.fromkeys(on, "")
        off = self.switches(path) - on if path.lower().endswith(".h") else frozenset()
        views: dict[bytes, list[str]] = {}
        unsettled: set[int] = set()
        for target in sorted(self.targets):
            view, open_ones = compiled_view(
                source, self._defines[target] | switched, self._undefined[target] | off
            )
            views.setdefault(view, []).append(target)
            unsettled.update(open_ones)
        readings = [
            _Reader(path, source, view, frozenset(targets)).items for view, targets in views.items()
        ]
        items = readings[0] if len(readings) == 1 else _join(source, readings)
        if unsettled and not path.lower().endswith(".h"):
            return _keep_unsettled(path, source, items, unsettled)
        return items

    def resolve(self, include: str, origin: str) -> str | None:
        """Project file an include line of *origin* names; None for a header outside."""
        if include.startswith("<"):
            return None
        key = (include, (self.root / origin).parent)
        if key not in self._resolved:
            self._resolved[key] = self._find(include.strip('"').replace("\\", "/"), key[1])
        return self._resolved[key]

    def _find(self, name: str, home: Path) -> str | None:
        for folder in (home, *self.folders):
            path = Path(folder, name)
            if path.is_file():
                path = path.resolve()
                root = self.root.resolve()
                if not path.is_relative_to(root):
                    return None
                found = path.relative_to(root).as_posix()
                if self.texts.get(found, b"") is not None:
                    return found
        return None


def _join(source: bytes, readings: Iterable[list[Item]]) -> list[Item]:
    """Unite what the views share; a function whose head a conditional splits joins at its end."""
    found: dict[tuple[str, str, int, str], Item] = {}
    for item in (item for items in readings for item in items):
        function = item.kind == "func"
        # The names of one extern line share its offset.
        key = (
            item.kind,
            item.name,
            item.end if function else item.start,
            item.text * (not function),
        )
        old = found.setdefault(key, item)
        if old is not item:
            old.targets |= item.targets
            old.start = min(old.start, item.start)
            old.top = min(old.top, item.top)
    regions = conditional_regions(source)
    for item in found.values():
        start, end = _whole_conditionals(regions, item.start, item.end)
        if item.kind == "func" or (start, end) != (item.start, item.end):
            item.start, item.end = start, end
            item.top = min(item.top, start)
            item.text = source[start:end].decode(**_ENCODING).rstrip("\n")
    result = sorted(found.values(), key=lambda item: (item.start, item.end))
    for before, after in itertools.pairwise(result):
        if after.start < before.end and after.start != before.start:
            raise ValueError(f"{after.path}: a condition splits {before.name or before.kind}")
    return result


def _keep_unsettled(path: str, source: bytes, items: list[Item], starts: set[int]) -> list[Item]:
    """Keep every conditional nobody settles as one piece of text, unless an item holds it."""
    for region in reversed(conditional_regions(source)):
        start, end = region[0][0], region[-1][1]
        if start not in starts or any(item.start <= start < item.end for item in items):
            continue
        inside = [item for item in items if start <= item.start < end]
        if not inside:
            continue
        text = source[start:end].decode(**_ENCODING).rstrip("\n")
        targets = frozenset[str]().union(*(item.targets for item in inside))
        whole = Item("raw", "condition", text, targets, top=start, start=start, end=end, path=path)
        whole.inside = tuple(item.name for item in inside if item.kind == "func")
        items = [item for item in items if item not in inside]
        items.append(whole)
    return sorted(items, key=lambda item: (item.start, item.end))


def _whole_conditionals(
    regions: Sequence[Sequence[tuple[int, int]]], start: int, end: int
) -> tuple[int, int]:
    """Extend a span over every conditional it holds only a part of."""
    for region in regions:
        first, last = region[0][0], region[-1][0]
        if last < start or first >= end or (start <= first and last < end):
            continue  # nearly all: the span has no part of it, or the whole
        if any(start <= at < end for at, _stop in region):
            start, end = min(start, region[0][0]), max(end, region[-1][1])
    return start, end
