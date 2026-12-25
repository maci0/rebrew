"""Write the C files of one original unit as one file.

Includes, macros, types and declarations come once, then the variables in the order the plan
asks for, then the functions in native order. Where two files disagree about a name, the text of
one of them changes in a way that keeps its code; every such place is noted.
"""

from __future__ import annotations

import bisect
import functools
import itertools
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath
lazy from collections.abc import Callable, Iterable, Mapping, Sequence
lazy from collections.abc import Set as AbstractSet
lazy from typing import Any

from rebrew.layout.c_items import (
    TOKENS,
    Item,
    Signature,
    SourceReader,
    declared_name,
    identifiers,
    parse_tree,
    squeeze,
    strip_comments,
    variable_type,
)
from rebrew.layout.values import QUALIFIER as _QUALIFIER
from rebrew.layout.values import element_size, plain

_NARROW = frozenset({"char", "uchar", "short", "ushort", "signedchar", "BYTE", "WORD"})
_ZERO = re.compile(r"\s*=\s*(?:\{[\s0,{}]*\}|0(?:\.0?f?)?|NULL)\s*;\s*$")
_OPTIMIZE = re.compile(r"optimize\(\s*\"(\w*)\"\s*,\s*(\w+)")
_ASSEMBLER = re.compile(r"\b__asm\s*(\{[^}]*\}|[^\n]*)")
_TAGGED = re.compile(r"\s*typedef\s+(struct|union|enum)\s+(\w+)\s*\{")
_VOLATILE = re.compile(r"\bvolatile\b")
_BODY_MACRO = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)", re.MULTILINE)
_ALIAS = re.compile(r"#\s*define\s+\w+\s+([A-Za-z_]\w*)\s*")
_ALIKE = frozenset({"word", "pointer"})
_FLOAT = re.compile(r"\b(?:float|double)\b")
_FLOATS = re.compile(r"\b(?:float|double)\b([^;(){}]*)")
_WORDS = frozenset(
    [
        "int",
        "uint",
        "long",
        "unsignedlong",
        "DWORD",
        "BOOL",
        "UINT",
        "LONG",
        "ULONG",
        "HRESULT",
        "HANDLE",
        "HWND",
        "HINSTANCE",
        "HMODULE",
        "HDC",
        "WPARAM",
        "LPARAM",
        "LRESULT",
        "COLORREF",
        "size_t",
    ]
)
#: Types of <windows.h> that a file without it may define in its own way.
_WINDOWS = frozenset(
    [
        "MSG",
        "POINT",
        "RECT",
        "SIZE",
        "GUID",
        "RGBQUAD",
        "PALETTEENTRY",
        "LOGPALETTE",
        "BITMAPINFO",
        "BITMAPINFOHEADER",
        "BITMAPFILEHEADER",
        "FILETIME",
        "SYSTEMTIME",
        "SECURITY_ATTRIBUTES",
        "CRITICAL_SECTION",
        "WIN32_FIND_DATA",
        "WAVEFORMATEX",
        "DIMOUSESTATE",
        "DIMOUSESTATE2",
        "DIDATAFORMAT",
        "DIOBJECTDATAFORMAT",
        "DIDEVICEOBJECTDATA",
        "DDSURFACEDESC2",
        "DDPIXELFORMAT",
        "DDSCAPS2",
        "SOCKADDR",
        "WSADATA",
    ]
)
_HANDLES = frozenset(
    [
        "HWND",
        "HINSTANCE",
        "HMODULE",
        "HANDLE",
        "HDC",
        "HRESULT",
        "HBITMAP",
        "HFONT",
        "HICON",
        "HCURSOR",
        "HKEY",
        "DWORD",
        "WORD",
        "BYTE",
        "BOOL",
        "UINT",
        "LONG",
        "ULONG",
        "WPARAM",
        "LPARAM",
        "LRESULT",
        "LPVOID",
        "LPSTR",
        "LPCSTR",
        "FARPROC",
    ]
)
_IMPORT = re.compile(r"__declspec\s*\(\s*dllimport\s*\).*\b(?:__stdcall|WINAPI)\b", re.DOTALL)
_BASIC = frozenset(
    [
        "void",
        "char",
        "short",
        "int",
        "long",
        "float",
        "double",
        "signed",
        "unsigned",
        "uint",
        "uchar",
        "ushort",
        "BYTE",
        "WORD",
        "DWORD",
        "BOOL",
    ]
)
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
    #: Bytes the variable takes in each target that has it.
    sizes: Mapping[str, int] = field(default_factory=dict)
    #: Section by target, where it is not *section*.
    sections: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True, order=True)
class Note:
    """A place where the merge had to decide something, for review."""

    kind: str
    name: str
    text: str


@dataclass(frozen=True, slots=True)
class Seen:
    """Type a file gives a variable, the type in force, and the declaration of the file."""

    mine: str
    other: str
    text: str
    #: Whether the declaration in force is volatile.
    volatile: bool = False


@dataclass(slots=True)
class _Local:
    """How one file sees names that the unit declares in another way."""

    calls: dict[str, tuple[Signature, tuple[Signature, ...]]] = field(default_factory=dict)
    variables: dict[str, Seen] = field(default_factory=dict)
    #: The same for names that differ for some targets only.
    macros: list[Item] = field(default_factory=list)
    #: Macros of the file that stand for one other name, with the targets that have them.
    aliases: dict[str, list[tuple[str, frozenset[str]]]] = field(default_factory=dict)
    #: What the file declares; it calls every other function without a prototype.
    view: _FileView | None = None


# types


def register_class(kind: str) -> str:
    """How a value travels: word, narrow, pointer, float, double, void, or a type of its own."""
    text = plain(kind)
    if text.endswith(("*", "]")):
        return "pointer"
    if text in {"float", "double", "void"}:
        return text
    if text in _WORDS or re.fullmatch(r"(LP|P)[A-Z]+|enum\w*", text):
        return "word"
    return "narrow" if text in _NARROW else text


def _same_types(a: Signature, b: Signature) -> bool:
    return plain(a.returns) == plain(b.returns) and [*map(plain, a.params)] == [
        *map(plain, b.params)
    ]


def _convention(sig: Signature) -> str:
    """Calling convention; <windows.h> has names of its own for ``__stdcall``."""
    return "__stdcall" if sig.convention in {"WINAPI", "CALLBACK"} else sig.convention


def compatible(a: Signature, b: Signature) -> bool:
    """Whether C89 accepts both; an empty parameter list goes with promoted parameters."""
    if plain(a.returns) != plain(b.returns) or _convention(a) != _convention(b):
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


_LITERALS = re.compile(f"({TOKENS.pattern})", re.DOTALL)


def rename_word(text: str, old: str, new: str) -> str:
    """Rename a name outside literals and comments; ``struct x`` renames the tag only."""
    parts = _LITERALS.split(text)
    tag, _, name = old.rpartition(" ")
    head = rf"(?<=\b{tag} )" if tag else r"(?<![\w.])(?<!->)"
    pattern = re.compile(rf"{head}{re.escape(name)}\b")
    return "".join(
        part if index % 2 else pattern.sub(new, part) for index, part in enumerate(parts)
    )


def _cast_variable(name: str, seen: Seen, *, lvalue: bool = False) -> str:
    """Expression for a variable as its file sees it; as an *lvalue* also behind an ``&``."""
    source = name if seen.other.endswith("]") else f"&{name}"
    mine = seen.mine
    if "(" in mine or (lvalue and mine.endswith("]")):
        # The declaration with (*) for the name is the type of a pointer to the variable.
        head = re.sub(r"^\s*extern\s+", "", strip_comments(seen.text)).rstrip("; \n")
        pointer = rename_word(head, name, "(*)").replace("(*)[]", "(*)[1]")
        return f"(*({pointer}) {source})"
    if not mine.endswith("]"):
        return f"(*({mine}*) {source})"
    inner, _, rest = mine.partition("[")
    rest = rest.partition("]")[2]
    return f"(({inner}{f'(*){rest}' if rest else '*'}) {source})"


def _by_value(seen: Seen) -> bool:
    """Whether a cast of the value reads the variable as its file does."""
    return (
        "(" not in seen.mine
        and seen.volatile == bool(_VOLATILE.search(seen.text))
        and {register_class(kind) for kind in (seen.mine, seen.other)} <= _ALIKE
        and not seen.mine.endswith("]")
        and not seen.other.endswith("]")
    )


def _assigned(node: Any) -> bool:
    """Whether an expression writes to the variable."""
    parent = node.parent
    while parent.type == "parenthesized_expression":
        node, parent = parent, parent.parent
    return parent.type == "update_expression" or (
        parent.type == "assignment_expression" and parent.children[0].id == node.id
    )


def _passes_differently(
    mine: Signature, other: Signature, floating: Sequence[bool], *, used: bool
) -> bool:
    """Whether the call passes or returns a value in a way no cast of a value expresses.

    *floating* tells for each argument whether it can be a floating point value.
    """
    if _convention(mine) != _convention(other):
        return True
    given = len(floating)
    returned = {register_class(mine.returns), register_class(other.returns)}
    if used and plain(mine.returns) != plain(other.returns) and not returned <= _ALIKE:
        return True
    fixed = [p for p in other.params if p not in {"...", "void"}]
    if other.params and given != len(fixed) and not ("..." in other.params and given > len(fixed)):
        return True
    named = list(itertools.takewhile(lambda p: p != "...", mine.params))
    for index in range(given):
        # Behind the named parameters a floating point value stays one.
        passed = {
            register_class(params[index])
            if index < len(params)
            else "double"
            if floating[index]
            else "word"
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
        #: Variables the body itself declares in another way than the unit.
        self.inner: dict[str, Seen] = {}
        #: The text as each target compiles it, where targets differ.
        self.views: dict[str, bytes] = {}

    def run(self) -> str:
        """Return the new text of the function."""
        code = self.item.text.encode("utf-8", "surrogateescape")
        if self.local.view:
            self.views = self.local.view.reader.views(code)
        nodes = self._nodes(code)
        for node in nodes:
            local = node.type in {"parameter_declaration", "declaration"}
            if local and node.parent.type != "translation_unit" and not self._redeclared(node):
                declarators = node.children_by_field_name("declarator")
                self.shadow.update(map(declared_name, declarators))
        for name in sorted(self.shadow & set(self.local.variables)):
            self.notes.add(Note("shadow", name, f"{self.item.name} has a local of this name"))
        for node in nodes:
            if node.type == "call_expression":
                self._call(node)
            elif node.type == "identifier":
                self._variable(node)
            elif node.type == "preproc_arg":
                self._macro(node)
        for start, end, text in sorted(
            dict.fromkeys(self.edits), key=lambda e: e[:2], reverse=True
        ):
            code = code[:start] + text.encode("utf-8", "surrogateescape") + code[end:]
        return code.decode("utf-8", "surrogateescape")

    def _nodes(self, code: bytes) -> list[Any]:
        """Nodes of the function; from each target's view where a condition splits a statement."""
        tree = parse_tree(code)
        if not (tree.has_error and self.views):
            return list(_walk(tree))
        nodes = [node for node in _walk(tree) if node.type == "preproc_arg"]
        for view in sorted({self.views[target] for target in self.item.targets}):
            nodes += (node for node in _walk(parse_tree(view)) if node.type != "preproc_arg")
        return nodes

    def _targets(self, node: Any) -> frozenset[str]:
        """Targets that compile the piece of the function *node* stands for."""
        if not self.views:
            return self.item.targets
        span = slice(node.start_byte, node.start_byte + 1)
        here = {name for name, view in self.views.items() if view[span].strip()}
        return self.item.targets & here or self.item.targets

    def _redeclared(self, node: Any) -> bool:
        """Drop an ``extern`` of a variable in the body that has another type at the top."""
        if not node.text.startswith(b"extern"):
            return False
        declarators = node.children_by_field_name("declarator")
        found: dict[str, Seen] = {}
        for declarator in declarators:
            name, mine = declared_name(declarator), variable_type(node, declarator)
            known = self.known.get("name", name, self.item.targets)
            other = next((item for item in known if item.type), None)
            if "(" in mine or not other or _same_variable(mine, other.type):
                return False
            text = node.text.decode("utf-8", "surrogateescape")
            found[name] = Seen(mine, other.type, text, bool(_VOLATILE.search(other.text)))
        self.edits.append((node.start_byte, node.end_byte, ""))
        self.inner.update(found)
        return True

    def _call(self, node: Any) -> None:
        function = node.child_by_field_name("function")
        name = function.text.decode("utf-8", "surrogateescape")
        if function.type != "identifier" or name in self.shadow:
            return
        targets = self._targets(node)
        clash = None
        rest = targets
        for real, on in self.local.aliases.get(name, ()):
            clash = clash or self._clash(name, real, rest & on)
            rest -= on
        clash = clash or self._clash(name, name, rest)
        if not clash:
            return
        mine, others = clash
        used = node.parent.type != "expression_statement"
        arguments = node.child_by_field_name("arguments").named_children
        floating = [self._may_float(child) for child in arguments if child.type != "comment"]
        differs = [o for o in others if _passes_differently(mine, o, floating, used=used)]
        if _targets(self.known.get("name", self.known.alias(name, targets), targets)) < targets:
            differs = []  # a cast needs a declaration in every target
        returns = any(plain(mine.returns) != plain(other.returns) for other in others)
        if differs:
            cast = self.known.cast(mine, name, targets)
            self.edits.append((function.start_byte, function.end_byte, cast))
            text = f"{self.item.name} calls it as {mine}, the unit declares {differs[0]}"
            self.notes.add(Note("call", name, text))
        elif used and returns and not _neutral(node):
            self.edits.append((node.start_byte, node.start_byte, f"(({mine.returns}) "))
            self.edits.append((node.end_byte, node.end_byte, ")"))

    def _may_float(self, node: Any) -> bool:
        """Whether an argument can be a floating point value."""
        text = node.text.decode("utf-8", "surrogateescape")
        inner = [child for child in node.named_children if child.type != "comment"]
        first = node.children[0] if node.children else node
        match node.type:
            case "number_literal":
                return "." in text
            case "identifier":
                return self._is_float(node, value=True)
            case "field_expression":
                return self._is_float(node.child_by_field_name("field"), value=True)
            case "call_expression":
                return self._is_float(node.child_by_field_name("function"), value=True)
            case "cast_expression":
                return bool(_FLOAT.fullmatch(text.partition(")")[0].strip("( ")))
            case "subscript_expression":
                return self._points_to_float(inner[0])
            case "pointer_expression":
                return first.type == "*" and self._points_to_float(inner[0])
            case "conditional_expression":
                return any(map(self._may_float, inner[1:]))
            case "binary_expression":
                calculates = node.children[1].type in {"+", "-", "*", "/"}
                return calculates and any(map(self._may_float, inner))
            case "unary_expression":
                return first.type == "-" and self._may_float(inner[0])
            case "parenthesized_expression" | "assignment_expression":
                return bool(inner) and self._may_float(inner[0])
        return False

    def _points_to_float(self, node: Any) -> bool:
        while node.type in {
            "parenthesized_expression",
            "binary_expression",
            "subscript_expression",
        }:
            node = node.named_children[0]
        if node.type == "cast_expression":
            return bool(_FLOAT.match(node.text.decode("utf-8", "replace").strip("( ")))
        field_name = node.child_by_field_name("field")
        return self._is_float(field_name or node, value=False)

    def _is_float(self, node: Any, *, value: bool) -> bool:
        """Whether a name is a floating point *value*, or else an array or pointer of them."""
        name = node.text.decode("utf-8", "surrogateescape")
        if node.type == "field_identifier":
            return name in self.known.float_fields()[value]
        own = _float_names(self.item.text)
        if any(name in names for names in own):
            return name in own[value]
        kinds = [
            known.sig.returns if known.sig else known.type
            for known in self.known.get("name", name, self.item.targets)
        ]
        return any((_FLOAT.fullmatch if value else _FLOAT.match)(plain(kind)) for kind in kinds)

    def _clash(
        self, name: str, called: str, targets: frozenset[str]
    ) -> tuple[Signature, tuple[Signature, ...]] | None:
        """What the file says about a function it calls by *name*, where the unit disagrees."""
        if not targets:
            return None
        called = self.known.alias(called, targets)
        if called in self.local.calls:
            return self.local.calls[called]
        sig = self._signature(called, targets)
        if sig is None or self._declared(name, called, targets):
            return None
        return Signature(name, "int", ()), (sig,)

    def _declared(self, name: str, called: str, targets: frozenset[str]) -> bool:
        view = self.local.view
        return (
            called == self.item.name
            or view is None
            or (called in self.known.imports and targets <= view.windows)
            or view.declares(called, targets)
            or (name != called and view.declares(name, targets))
        )

    def _signature(self, name: str, targets: frozenset[str]) -> Signature | None:
        found = self.known.get("name", name, targets)
        return next((item.sig for item in found if item.sig), None)

    def _variable(self, node: Any) -> None:
        name = node.text.decode("utf-8", "surrogateescape")
        pair = self.inner.get(name) or self.local.variables.get(name)
        parent = node.parent
        if not pair or name in self.shadow or parent.type.endswith("declarator"):
            return
        if parent.type != "pointer_expression" or parent.children[0].type != "&":
            value = _by_value(pair) and not _assigned(node)
            text = f"(({pair.mine}) {name})" if value else _cast_variable(name, pair)
            self.edits.append((node.start_byte, node.end_byte, text))
        elif not pair.mine.endswith("]") and parent.parent.type != "cast_expression":
            self.edits.append((parent.start_byte, parent.end_byte, f"(({pair.mine}*) &{name})"))

    def _macro(self, node: Any) -> None:
        """Cast the variables a macro of the body names."""
        text = node.text.decode("utf-8", "surrogateescape")
        for name in sorted(identifiers(text) - self.shadow):
            if seen := self.inner.get(name) or self.local.variables.get(name):
                text = rename_word(text, name, _cast_variable(name, seen, lvalue=True))
        self.edits.append((node.start_byte, node.end_byte, text))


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


@functools.lru_cache(maxsize=4096)
def _float_names(text: str) -> tuple[frozenset[str], frozenset[str]]:
    """Names *text* declares as arrays or pointers of floating point values, and as values."""
    names: tuple[set[str], set[str]] = (set(), set())
    for match in _FLOATS.finditer(strip_comments(text)):
        for declarator in re.sub(r"=[^,;]*", "", match[1]).split(","):
            words = re.findall(r"\b[A-Za-z_]\w*", declarator)
            if not words or (len(words) > 1 and "[" not in declarator):
                break  # the next parameter
            names["*" not in declarator and "[" not in declarator].add(words[0])
    return frozenset(names[0]), frozenset(names[1])


class _Known:
    """Names in force, each with the targets that see it."""

    def __init__(self) -> None:
        self.table: dict[tuple[str, str], list[Item]] = defaultdict(list)
        #: Functions of system libraries that a file declares by hand.
        self.imports: set[str] = set()
        self._fields: tuple[frozenset[str], frozenset[str]] | None = None

    def float_fields(self) -> tuple[frozenset[str], frozenset[str]]:
        """Fields of all structures that are arrays or pointers of floats, and float values."""
        if self._fields is None:
            found = [
                _float_names(item.text)
                for (space, _name), items in self.table.items()
                if space == "type"
                for item in items
            ]
            self._fields = (
                frozenset[str]().union(*(arrays for arrays, _values in found)),
                frozenset[str]().union(*(values for _arrays, values in found)),
            )
        return self._fields

    def add(self, item: Item) -> None:
        self.table[item.space, item.name].append(item)

    def get(self, space: str, name: str, targets: frozenset[str]) -> list[Item]:
        return [i for i in self.table.get((space, name), ()) if i.targets & targets]

    def find(self, item: Item) -> list[Item]:
        return self.get(item.space, item.name, item.targets)

    def alias(self, name: str, targets: frozenset[str]) -> str:
        """Name behind macros that only stand for another name."""
        for _ in range(4):
            macros = self.get("define", name, targets)
            match = _ALIAS.fullmatch(strip_comments(macros[0].text)) if macros else None
            if not match or match[1] == name:
                break
            name = match[1]
        return name

    def has_type(self, name: str, targets: frozenset[str]) -> bool:
        """Whether each of *targets* knows the type or macro *name*."""
        found = _targets(
            item
            for space, key in (
                ("type", name),
                ("define", name),
                ("type", f"struct {name}"),
                ("type", f"union {name}"),
                ("type", f"enum {name}"),
            )
            for item in self.table.get((space, key), ())
        )
        return found >= targets

    def cast(self, sig: Signature, name: str, targets: frozenset[str]) -> str:
        """The function *name* as a function of type *sig*."""

        def written(kind: str) -> str:
            pointer = kind.rstrip().endswith("*") or "(" in kind
            words = _QUALIFIER.sub(" ", kind).replace("*", " ").split()
            known = all(word in _BASIC or self.has_type(word, targets) for word in words)
            return "void*" if pointer and ("(" in kind or not known) else kind

        params = ", ".join(map(written, sig.params))
        return f"(({written(sig.returns)}({sig.convention}*)({params})) {name})"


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
        #: Targets for which the file sees <windows.h>.
        self.windows = _includes_windows(
            [*content, *(i for file, on in self.seen.items() for i in reader.system(file, on))]
        )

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

    def names(self, name: str) -> list[Item]:
        """What the headers say about a function or variable."""
        return [
            item.for_targets(here)
            for path, on in self.seen.items()
            for item in self.reader.index(path).get(("name", name), ())
            if (here := item.targets & on)
        ]

    def declares(self, name: str, targets: frozenset[str]) -> bool:
        """Whether every one of *targets* sees a declaration of the name."""
        found = _targets(self.own.get(name, ()))
        for path, on in self.seen.items():
            if targets <= found:
                return True
            for item in self.reader.index(path).get(("name", name), ()):
                found |= item.targets & on
        return targets <= found


def _includes_windows(items: Iterable[Item]) -> frozenset[str]:
    return _targets(
        item for item in items if item.kind == "include" and item.name.lower() == "<windows.h>"
    )


def external(item: Item) -> Item:
    """Declaration of the variable *item* defines."""
    head = strip_comments(item.text).partition("=")[0].rstrip("; \n").lstrip()
    head = re.sub(r"^(?:static|extern)\s+", "", head)
    if "#" in head:  # a condition splits the definition
        base, bracket, rest = item.type.partition("[")
        if "(" in item.type:
            raise ValueError(f"{item.path}: a condition splits {item.name}")
        head = f"{base} {item.name}{bracket}{rest}"
    return replace(item, kind="extern", text=f"extern {head};", lead=[])


def declaration(item: Item) -> Item:
    """Declaration of the function *item* defines."""
    code = item.text.encode("utf-8", "surrogateescape")
    head = code[: item.body - item.start].decode("utf-8", "surrogateescape")
    text = strip_comments(head).strip()
    if "#" not in text:
        text = re.sub(r"\s+", " ", text)
    end = "\n;" if text.rpartition("\n")[2].lstrip().startswith("#") else ";"
    return replace(item, kind="proto", text=text + end, lead=[])


def is_static(item: Item) -> bool:
    """Whether the definition *item* is visible in its own file only."""
    head = re.split(r"[=({]", strip_comments(item.text), maxsplit=1)[0]
    return "static" in head.split()


def _qualifiers(item: Item) -> set[str]:
    """``const`` and ``volatile`` of a variable."""
    return {*re.findall(r"\b(?:const|volatile)\b", item.text.partition("=")[0])}


def _targets(items: Iterable[Item]) -> frozenset[str]:
    return frozenset[str]().union(*(item.targets for item in items))


def _without_guards(content: list[Item]) -> list[Item]:
    """Drop a macro that only renames what the includes between it and its ``#undef`` declare."""
    drop: set[int] = set()
    for index, item in enumerate(content):
        if item.kind == "define":
            for behind in content[index + 1 :]:
                if (behind.kind, behind.name) == ("undef", item.name):
                    drop |= {id(item), id(behind)}
                if behind.kind not in {"define", "undef", "include"} or is_code(behind):
                    break
    return [item for item in content if id(item) not in drop]


def _unaliased(content: list[Item]) -> list[Item]:
    """Declare the real name where a macro of the file stands for the declared one."""
    aliases = [
        (item, match[1])
        for item in content
        if item.kind == "define" and (match := _ALIAS.fullmatch(strip_comments(item.text)))
    ]
    names = {macro.name for macro, _real in aliases}
    result: list[Item] = []
    for item in content:
        rest = item.targets
        if item.kind in {"proto", "extern", "data"} and item.name in names:
            for macro, real in aliases:
                if macro.name == item.name and (here := rest & macro.targets):
                    text = rename_word(item.text, item.name, real)
                    result.append(replace(item.for_targets(here), name=real, text=text))
                    rest -= here
        if rest:
            result.append(item if rest == item.targets else item.for_targets(rest))
    return result


def is_code(item: Item) -> bool:
    """Whether the item includes a C file."""
    return item.kind == "include" and item.name.lower().endswith('.c"')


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
        data: Mapping[str, frozenset[str]] | None = None,
        staying: Mapping[str, frozenset[str]] | None = None,
        shared: frozenset[str] = frozenset(),
        outside: frozenset[str] = frozenset(),
    ) -> None:
        """Merge *functions*, which are in native order, into the project file *unit*.

        *rows* holds the targets of every function row by file and name, *data* the targets that
        have a variable in a file. A file is compiled for the targets that have either in it.
        *staying* holds the files that remain beside the unit, with the targets that keep even the
        variables of the unit there; *shared* are the variables such a file still uses. Targets
        *outside* the plan keep the order of their variables.
        """
        self.reader = reader
        self.unit = unit
        self.functions = functions
        self.rows = rows
        self.variables = variables
        self.files = list(dict.fromkeys(function.path for function in functions))
        if unit not in self.files and (
            any(path == unit for path, _name in rows) or (data and data.get(unit))
        ):
            self.files.append(unit)
        self.notes: set[Note] = set()
        #: Functions of the merged files that no longer have a body for some target.
        self.lost: list[Function] = []
        #: Functions that the unit's own file keeps although they belong elsewhere.
        self.guests: list[str] = []
        self._rank = {(f.path, f.name): index for index, f in enumerate(functions)}
        compiled = {path: set((data or {}).get(path, ())) for path in self.files}
        for (file, _name), on in rows.items():
            if file in compiled:
                compiled[file] |= on
        self._compiled = {path: frozenset(on) for path, on in compiled.items()}
        self.domain = frozenset[str]().union(*self._compiled.values())
        self._conditions = Conditions(defines)
        self._wanted = {variable.name for variable in variables}
        self._staying = staying or {}
        self._shared = shared
        self._outside = outside
        self._definitions: dict[str, list[Item]] = defaultdict(list)
        self._known = _Known()
        self._headers: list[Item] = []
        #: Macros of headers that hold for some files only, and the files that had them.
        self._removed: dict[str, frozenset[str]] = {}
        self._wrapped: dict[str, list[Item]] = defaultdict(list)
        self._helpers: dict[str, list[tuple[str, frozenset[str]]]] = defaultdict(list)
        self._written: dict[tuple[str, str], frozenset[str]] = defaultdict(frozenset)
        self._top: dict[str, list[Item]] = {"define": [], "type": [], "name": []}
        self._blocks: list[tuple[float, int, str, frozenset[str]]] = []
        #: Functions whose text waits until the declarations of all files are known.
        self._later: list[tuple[int, Item, list[Item], _Local, list[Item], list[str]]] = []
        self._views: dict[str, _FileView] = {}
        self._expands: dict[str, frozenset[str]] = {}
        self._windows = frozenset[str]()
        #: Names a header declares in another way than the definition, with those targets.
        self._hidden: dict[str, frozenset[str]] = {}
        #: Declarations without parameters: the calls of such a file pass what they like.
        self._open: list[tuple[Item, Signature, _Local]] = []
        #: Types whose own types are being imported or are there: they can name each other.
        self._importing: set[tuple[str, str]] = set()
        #: What follows the last function of each file.
        self._tails: list[tuple[list[Item], _Local, list[Item]]] = []
        #: Functions without a row: what stands in front of them, and their rank without a user.
        self._helped: list[tuple[Item, list[Item], _Local, int, list[Item]]] = []
        #: Macros with several meanings and those in force where a file includes C code.
        self._macros_at: dict[tuple[str, int], tuple[set[str], list[Item]]] = {}
        #: Include lines that stay in their place, by file.
        self._placed: set[tuple[str, str]] = set()
        #: Text between the functions, with its place among their ranks.
        self._between: list[tuple[float, Item]] = []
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
        for path in self.files:
            if path in self._staying:
                items[path] = [
                    part for item in items[path] for part in self._left_behind(path, item)
                ]
            items[path] = _unaliased(_without_guards(self._switched(path, items[path])))
            self._placed_headers(path, items[path])
        self._order_headers(items)
        seen: dict[str, frozenset[str]] = {}
        for header in self._headers:
            if path := self.reader.resolve(header.name, self.unit):
                self._scan(path, header.targets, self._known, seen)
        self._windows = _includes_windows(
            [
                *self._headers,
                *(i for path, on in seen.items() for i in self.reader.system(path, on)),
            ]
        )
        for (space, name), found in list(self._known.table.items()):
            if space == "name" and (other := self._known.alias(name, self.domain)) != name:
                self._known.table[space, other] += found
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
        self._expands.clear()  # the files brought macros along
        for variable in self.variables:
            self._define_declared(variable)
        for item, sig, local in self._open:
            found = [o.sig for o in self._known.find(item) if o.sig and o.sig.params]
            if found and item.name not in local.calls:
                local.calls[item.name] = (sig, tuple(dict.fromkeys(found)))
        self._place_helpers()
        for waiting in self._later:
            self._place(*waiting)
        for pending, local, scoped in self._tails:
            self._place_pending(len(self.functions), pending, local, scoped)
        self._forward()
        for function in self.functions:
            if lost := function.targets - self._written[function.path, function.name]:
                self.lost.append(replace(function, targets=lost))
        return self._write()

    def _left_behind(self, path: str, item: Item) -> list[Item]:
        """Declare an external function or variable that stays in its file."""
        if item.kind not in {"data", "func"} or is_static(item):
            return [item]
        if item.kind == "func":
            return [item if (path, item.name) in self.rows else declaration(item)]
        if item.name not in self._wanted:
            return [external(item)]
        stays = item.targets & self._staying[path]
        parts = [item.for_targets(item.targets - stays), external(item.for_targets(stays))]
        return [part for part in parts if part.targets]

    # -- headers

    def _switched(self, path: str, content: list[Item]) -> list[Item]:
        """Put declarations a header gives only to this file, by a macro, into the file."""
        view = _FileView(self.reader, path, content)
        macros = {item.name for item in content if item.kind == "define"}
        extra: list[Item] = []
        used: set[str] = set()
        for header, on in view.seen.items():
            if not (switches := self.reader.switches(header) & macros):
                continue
            used |= switches
            base = {(item.kind, item.name, item.text) for item in self.reader.items(header)}
            for item in self.reader.items(header, switches):
                here = item.targets & on
                if here and item.kind != "undef" and (item.kind, item.name, item.text) not in base:
                    extra.append(replace(item.for_targets(here), path=path))
        if not used:
            return content
        content = [item for item in content if item.kind != "define" or item.name not in used]
        last = max(index for index, item in enumerate(content) if item.kind == "include")
        return [*content[: last + 1], *extra, *content[last + 1 :]]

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

    def _is_body(self, item: Item, path: str) -> bool:
        """Whether the line includes C code, which stays in its place."""
        found = self.reader.resolve(item.name, path)
        if not found or found == self.unit:
            return False
        return not found.lower().endswith(".h") or (path, item.name) in self._placed

    def _placed_headers(self, path: str, content: list[Item]) -> None:
        """Find headers whose functions use what the file declares in front of the include."""
        front: set[str] = set()
        for item in content:
            if item.kind != "include":
                front.add(item.name.rpartition(" ")[2])
            elif front and (found := self.reader.resolve(item.name, path)):
                for inner in self.reader.items(found):
                    if inner.kind == "func" and identifiers(inner.text) & front:
                        self._placed.add((path, item.name))
                        break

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
                if item.kind != "include" or self._is_body(item, path):
                    continue
                name = item.name
                if found := self.reader.resolve(name, path):
                    if found == self.unit:
                        continue
                    name = self._spell(found)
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
                if _QUALIFIER.fullmatch(name):
                    continue  # for compilers without this keyword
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
                if old.kind == "func":
                    return
                self._hide(item)
                break
        if item.sig:
            self._known.add(item)

    def _hide(self, item: Item) -> None:
        """Let the headers declare another name where they contradict the definition *item*."""
        kept: list[Item] = []
        for old in self._known.table["name", item.name]:
            here = old.targets & item.targets
            if old.kind not in {"proto", "extern"} or not here or old.path in self.files:
                kept.append(old)
                continue
            self._hidden[item.name] = self._hidden.get(item.name, frozenset()) | here
            if rest := old.targets - here:
                kept.append(old.for_targets(rest))
        self._known.table["name", item.name] = kept

    def _covered(self, item: Item) -> bool:
        same = [o for o in self._known.find(item) if squeeze(o.text) == squeeze(item.text)]
        return bool(same) and _targets(same) >= item.targets

    def _keep(self, item: Item) -> None:
        """Put a declaration at the top of the unit, once."""
        self._known.add(item)
        top = self._top[item.space]
        for index, old in enumerate(top):
            if (old.kind, old.name) == (item.kind, item.name) and squeeze(old.text) == squeeze(
                item.text
            ):
                # A type that the text names may stand behind the old place for some targets.
                words = identifiers(item.text) if item.space == "type" else frozenset()
                if any(
                    later.targets & item.targets - old.targets and later.name.split()[-1] in words
                    for later in top[index + 1 :]
                    if later.name
                ):
                    continue
                old.targets |= item.targets
                return
        top.append(item)

    def _prototype(self, item: Item, local: _Local) -> None:
        assert item.sig is not None
        found = [o for o in self._known.find(item) if o.sig]
        clash = [o for o in found if o.sig and not compatible(o.sig, item.sig)]
        if clash and clash[0].sig:
            used = clash[0].sig
            here = item.targets & _targets(clash)
            if here == self._compiled[item.path]:
                others = tuple(dict.fromkeys(other.sig for other in clash if other.sig))
                local.calls[item.name] = (item.sig, others)
            else:
                cast = self._known.cast(item.sig, item.name, here)
                self._local_macro(item, cast, here, local)
            text = f"{item.sig} in {item.path}, {used} in {clash[0].path}"
            self._note("prototype", item.name, text)
            if missing := item.targets - _targets(found):
                self._keep(item.for_targets(missing))
            return
        if not item.sig.params:
            self._open.append((item, item.sig, local))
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
                volatile = bool(_VOLATILE.search(other.text.partition("=")[0]))
                seen = Seen(item.type, other.type, item.text, volatile)
                if here == self._compiled[item.path]:
                    local.variables[item.name] = seen
                else:
                    cast = _cast_variable(item.name, seen, lvalue=True)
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
            declared = {
                item.name
                for file, others in items.items()
                if file != path
                for item in others
                if item.kind in {"extern", "data"}
            }
            front = self._in_front(path, content, declared)
            for item in content:
                if item.kind == "data" and item.name in front - self._wanted:
                    self._show(item)
                    self._keep(item)

    def _in_front(self, path: str, content: Sequence[Item], declared: set[str]) -> set[str]:
        """Variables above those the plan places: the *declared* ones, and what an outside target
        has there. LINK orders COMMON itself."""
        ranks = {variable.name: rank for rank, variable in enumerate(self.variables, 1)}
        placed = {
            target: [
                item.name
                for item in content
                if item.kind == "data"
                and target in item.targets
                and ("=" in item.text or is_static(item))
            ]
            for target in sorted(self._outside)
        }
        front = set(declared)
        for own in placed.values():
            last = max((place for place, name in enumerate(own) if name in ranks), default=0)
            front.update(own[:last])
        for target, own in placed.items():
            order = [ranks.get(name, 0 if name in front else len(ranks) + 1) for name in own]
            if order != sorted(order):
                raise ValueError(f"{path}: {target} would get another order of variables")
        return front

    def _define_declared(self, variable: Definition) -> None:
        """Define a variable by its declaration for every target that has no definition yet."""
        if variable.value is None:
            return
        done = _targets(self._definitions[variable.name])
        known = self._known.get("name", variable.name, self.domain)
        by_text: dict[str, list[str]] = defaultdict(list)
        kinds: dict[str, str] = {}
        problem = ""
        for target in sorted((self.domain - done) & variable.sizes.keys()):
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

    def _declared_text(
        self, variable: Definition, found: Item | None, target: str
    ) -> tuple[str, str]:
        """Definition and type for one target; empty when the target does not have the variable."""
        assert variable.value is not None
        kind = found.type if found else variable.type
        if not re.fullmatch(r"[\w\s*]+(?:\[[^\]]*\])*", kind):
            raise ValueError("no source of the unit declares it")
        base, bracket, rest = kind.partition("[")
        for word in _QUALIFIER.sub(" ", base).replace("*", " ").split():
            if (
                word not in _BASIC
                and not (word in _WORDS | _HANDLES | _WINDOWS and target in self._windows)
                and not self._known.has_type(word, frozenset({target}))
            ):
                raise ValueError(f"no source of the unit declares its type {word}")
        if bracket and rest.startswith("]"):
            same, _, bounds = variable.type.partition("[")
            size, _, inner = bounds.partition("]")
            if plain(same) == plain(base) and size and inner == rest[1:]:
                rest = bounds
            elif count := variable.sizes[target] // element_size(kind):
                rest = f"{count}{rest}"
            else:
                raise ValueError(f"no data row of {target} has its size")
            kind = f"{base}[{rest}"
        values = variable.value(kind)
        if target not in values:
            return "", kind
        value = values[target]
        kinds = re.match(r"extern\s+((?:(?:const|volatile)\s+)*)", found.text) if found else None
        words = re.sub(r"\s+", " ", kinds[1]) if kinds else ""
        head = f"{words}{base.strip()} {variable.name}{bracket}{rest}"
        return f"{head} = {value};" if value else f"{head};", kind

    def _add_definition(self, item: Item) -> None:
        """Take a definition; a header that contradicts it declares another name."""
        if item.name in self._shared:
            item = replace(item, text=re.sub(r"^static\s+", "", item.text))
        self._show(item)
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

    def _show(self, item: Item) -> None:
        """Hide the header declarations that the definition *item* contradicts."""
        for old in self._known.find(item):
            if old.kind == "extern" and not _same_variable(old.type, item.type):
                text = f"{item.type} in {item.path}, {old.type} in {old.path}"
                self._note("variable", item.name, text)
            elif old.kind != "extern" or (
                not is_static(item) and _qualifiers(old) == _qualifiers(item)
            ):
                continue
            self._hide(item)
            return

    def _import_types(self, item: Item) -> None:
        """Bring what a definition from another file names along."""
        self._importing.add((item.path, item.text))
        missing = {
            word
            for word in identifiers(item.text) - {item.name, *item.name.split()}
            if not self._known.has_type(word, item.targets)
            and not _targets(self._known.get("name", word, item.targets)) >= item.targets
        }
        for other in self.reader.items(item.path):
            here = other.targets & item.targets
            if not missing or not here:
                continue
            if other.kind == "data" and other.name in missing - self._wanted:
                if not strip_comments(other.text).lstrip().startswith("static"):
                    self._keep(external(other.for_targets(here)))
                continue
            if (
                other.kind in {"type", "define", "proto", "extern"}
                and other.name.split()[-1:]
                and (other.name.split()[-1] in missing)
            ):
                # What the target already knows stays as it is.
                here -= _targets(self._known.find(other))
                if here:
                    if (other.path, other.text) not in self._importing:
                        self._import_types(other.for_targets(here))
                    self._keep(other.for_targets(here))
            elif other.kind == "include" and (found := self.reader.resolve(other.name, item.path)):
                seen: dict[str, frozenset[str]] = {}
                self.reader.close(found, here, seen)
                if names := {
                    word
                    for word in missing
                    if any(word in self.reader.names(file) for file in seen)
                }:
                    self._add_header(self._spell(found), here)
                    missing -= names

        for other in self.reader.items(item.path):
            here = other.targets & item.targets
            if missing and here and other.kind == "include" and other.name.startswith("<"):
                self._add_header(other.name, here)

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
        ranked = (item.name for item in content if (path, item.name) in self._rank)
        suffix = next(ranked, PurePosixPath(path).stem)
        others = [item for file, more in items.items() if file != path for item in more]
        positional = self._redefined(content)
        names, scoped = self._clashes(path, content, suffix, positional)
        in_force: list[Item] = []
        for name, found in self._definitions.items():
            self._definitions[name] = [
                _renamed(item, names) if item.path == path else item for item in found
            ]
        local = _Local(view=self._views[path])
        for item in content:
            if item.kind == "define" and (match := _ALIAS.fullmatch(strip_comments(item.text))):
                local.aliases.setdefault(item.name, []).append((match[1], item.targets))
        for name in sorted(self._hidden):
            meant = {real for found in local.aliases.values() for real, _on in found}
            if path in self._users[name] or name in meant:
                for item in self._views[path].names(name):
                    shown = replace(item, path=path)
                    if item.kind == "proto":
                        self._prototype(shown, local)
                    elif item.kind == "extern":
                        self._variable(shown, local)
        optimize: list[str] = []
        pending: list[Item] = []
        last = behind = 0
        defined = Counter(item.name for item in content if item.kind == "func")
        highest = dict.fromkeys(self._outside, 0)
        for item in content:
            if any(item is macro for macro in scoped):
                continue
            if item.name in positional and item.kind in {"define", "undef"}:
                in_force = self._replace_macro(in_force, item)
                continue
            if item.kind == "include":
                if self._is_body(item, path):
                    line = f"#include {self._spell(str(self.reader.resolve(item.name, path)))}"
                    pending.append(replace(item, text=line))
                    self._macros_at[path, item.start] = (positional, in_force)
                continue
            if item.kind == "undef" and (
                any(macro.name == item.name for macro in scoped) or self._idle(item, content)
            ):
                continue
            item = _renamed(item, names)
            match item.kind:
                case "type" | "define":
                    if item.name in _HANDLES and "{" not in item.text:
                        item = item.for_targets(item.targets - self._windows)
                        if not item.targets:
                            continue
                    if item.kind == "type" and (scoped or in_force):
                        head, tail = self._around(item.text, [*scoped, *in_force])
                        item = replace(item, text=f"{head}{item.text}{tail}")
                    if not self._covered(item):
                        self._keep(item)
                case "proto":
                    if _IMPORT.search(item.text):
                        self._known.imports.add(item.name)
                        # <windows.h> may declare it in its own way.
                        if here := item.targets & self._windows:
                            self._hide(item.for_targets(here))
                            held = self._hidden.get(item.name, frozenset())
                            self._hidden[item.name] = held | here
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
                    macros = [*scoped, *in_force]
                    if rank is None:
                        self._helper(item, pending, local, behind, macros)
                        continue
                    if defined[item.name] > 1 and item.targets <= self._outside:
                        rank = last  # the name has its rank from another target
                    for target in sorted(item.targets & self._outside):
                        if rank < highest[target]:
                            text = f"{target} would get another order of functions at {item.name}"
                            raise ValueError(f"{path}: {text}")
                        highest[target] = rank
                    last, behind = rank, rank + 1
                    self._later.append((rank, item, pending, local, macros, optimize.copy()))
                    pending = []
                case "comment":
                    self._note("comment", path, f"at the end of the file: {squeeze(item.text)}")
                case "data" if item.name in self._wanted or self._declared(item, others):
                    pass
                case kind:
                    for name in item.inside:
                        self._written[path, name] |= item.targets
                    if kind == "data":
                        self._show(item)
                    if kind != "data":
                        self._note(kind, item.name, f"{path}: kept in place: {item.text[:60]!r}")
                    else:
                        self._known.add(item)
                    pending.append(item)
        for part in pending:
            self._note("rest", part.name, f"{path}: nothing follows it: {part.text[:60]!r}")
            self._between.append((len(self.functions), part))
        self._tails.append((pending, local, [*scoped, *in_force]))

    @staticmethod
    def _redefined(content: list[Item]) -> set[str]:
        """Macros the file gives more than one meaning for one target, or for C code it includes."""
        seen: dict[str, list[Item]] = defaultdict(list)
        result: set[str] = set()
        code = 0
        start: dict[str, int] = {}
        for item in content:
            code += is_code(item)
            if item.kind == "undef" and start.get(item.name, code) < code:
                result.add(item.name)
            if item.kind == "define":
                for old in seen[item.name]:
                    if old.targets & item.targets and squeeze(old.text) != squeeze(item.text):
                        result.add(item.name)
                seen[item.name].append(item)
                start[item.name] = code
        return result

    @staticmethod
    def _replace_macro(in_force: list[Item], item: Item) -> list[Item]:
        """Macros in force behind a ``#define`` or ``#undef``."""
        result: list[Item] = []
        for macro in in_force:
            rest = macro.targets - item.targets if macro.name == item.name else macro.targets
            if rest:
                result.append(macro.for_targets(rest))
        return [*result, item] if item.kind == "define" else result

    def _declared(self, item: Item, others: Sequence[Item]) -> bool:
        """Whether a variable without a place in the plan already stands at the top."""
        if self._covered(item):
            return True
        self._show(item)
        shared = any(o.kind in {"extern", "data"} and o.name == item.name for o in others)
        if shared or self._known.find(item):
            self._keep(item)
            return True
        return False

    def _meaning(self, item: Item, macros: Iterable[Item]) -> str:
        """Text of a helper with the *macros* it reaches; equal ones are one function."""
        words = self._reached(item.text)
        used = {squeeze(macro.text) for macro in macros if macro.name in words}
        return "\n".join([*sorted(used), squeeze(item.text)])

    def _helper(
        self, item: Item, pending: list[Item], local: _Local, rank: int, macros: list[Item]
    ) -> None:
        """A function without a row stands once in front of its first user, else at *rank*."""
        text = self._meaning(item, macros)
        held = [on for known, on in self._helpers[item.name] if known == text]
        if missing := item.targets.difference(*held):
            self._helpers[item.name].append((text, missing))
            helper = item.for_targets(missing)
            self._helped.append((helper, pending.copy(), local, rank, macros))
            pending.clear()

    def _place_helpers(self) -> None:
        """Put every helper in front of the first function that reaches it."""
        names = {part.name for item, pending, *_ in self._helped for part in (*pending, item)}
        #: Rank of the first user of a name in each target.
        first: dict[tuple[str, str], int] = {}

        def rank_of(part: Item, rank: int) -> int:
            return min((first.get((part.name, on), rank) for on in part.targets), default=rank)

        def use(item: Item, rank: int) -> None:
            for key in itertools.product(identifiers(item.text) & names, item.targets):
                first[key] = min(rank, first.get(key, rank))

        for rank, item, *_ in self._later:
            use(item, rank)
        # A helper calls only helpers above it, so the last one settles its callees.
        for item, _pending, _local, rank, _macros in reversed(self._helped):
            use(item, rank_of(item, rank))
        for item, pending, local, rank, macros in self._helped:
            for part in (*pending, item):
                body = part.text
                head = tail = ""
                if part.kind == "func":
                    body = _Rewriter(part, local, self._known, self.notes).run()
                    casts = [macro for macro in local.macros if macro.name != part.name]
                    head, tail = self._around(body, [*macros, *casts])
                text = head + "\n".join([*part.lead, body]) + tail
                place = rank_of(part, rank_of(item, rank)) - 0.5
                self._between.append((place, part))
                self._blocks.append((place, len(self._blocks), text, part.targets))

    def _clashes(
        self, path: str, content: list[Item], suffix: str, positional: set[str]
    ) -> tuple[dict[str, str], list[Item]]:
        """New names for what differs from another file, and macros for its functions only."""
        names: dict[str, str] = {}
        scoped = [macro for macro in self._wrapped[path] if macro.name not in positional]
        for item in content:
            if item.kind not in {"type", "define"} or item.name in positional:
                continue
            text = squeeze(item.text)
            found = self._known.find(item)
            clash = [
                other
                for other in found
                if (squeeze(other.text) != text or other.pack != item.pack)
                and not (f"{item.name};" in {text, squeeze(other.text)} and " " in item.name)
            ]
            if item.kind == "define":
                if any(squeeze(o.text) == text for o in found):
                    continue
                if not clash:
                    others = [
                        (file, squeeze(o.text))
                        for file, o in self._macros[item.name]
                        if file != path and o.targets & item.targets
                    ]
                    alike = {file for file, other in others if other == text}
                    declared = any(
                        o.space == "name" and o.name == item.name and o.targets & item.targets
                        for o in content
                    )
                    strangers = self._users[item.name] - alike - {path}
                    if not strangers and not declared and all(o == text for _, o in others):
                        continue
                scoped.append(item)
                origin = clash[0].path if clash else "names in other files"
                self._note("macro", item.name, f"{path} differs from {origin}")
            elif clash or item.name in _WINDOWS:
                bare = item.name.split()[-1]
                self._rename_type(path, content, bare, f"{bare}_{suffix}", names)
                if not clash:
                    continue
                text = f"{path} differs from {clash[0].path}; written as {bare}_{suffix}"
                self._note("type", item.name, text)
        for item in content:
            if item.kind == "func" and (path, item.name) not in self.rows:
                mine = self._meaning(item, scoped)
                held = self._helpers[item.name]
                differs = any(on & item.targets and text != mine for text, on in held)
                if differs or any(file != path and name == item.name for file, name in self._rank):
                    names[item.name] = f"{item.name}_{suffix}"
                    text = f"{path} has another body; written as {names[item.name]}"
                    self._note("helper", item.name, text)
        # A type that names a renamed one is another type too.
        changed = bool(names)
        while changed:
            changed = False
            for item in content:
                bare = item.name.split()[-1] if item.kind == "type" and item.name else ""
                if not bare or bare in names or not self._known.find(item):
                    continue
                if identifiers(item.text) & (names.keys() - {bare}):
                    self._rename_type(path, content, bare, f"{bare}_{suffix}", names)
                    changed = True
        return names, scoped

    def _rename_type(
        self, path: str, content: list[Item], bare: str, new: str, names: dict[str, str]
    ) -> None:
        """Rename a type and its tag in one file; targets without an own type keep the old one."""
        if bare in names:
            return
        own = [item for item in content if item.kind == "type" and item.name.split()[-1:] == [bare]]
        tags = {item.name.split()[0] for item in own if " " in item.name}
        names[bare] = new
        names.update({f"{tag} {bare}": new for tag in sorted(tags)})
        for item in own:
            if (tagged := _TAGGED.match(strip_comments(item.text))) and tagged[2] != bare:
                names[f"{tagged[1]} {tagged[2]}"] = new
        if tags and all(" " in item.name for item in own):
            # The typedef comes from a header and still means the other structure.
            tag = min(tags)
            self._keep(Item("type", new, f"typedef {tag} {new} {new};", _targets(own), path=path))
        if rest := self._compiled[path] - _targets(own):
            self._keep(Item("define", new, f"#define {new} {bare}", rest, path=path))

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
        # The definition of a function is what its own name means.
        scoped = [*scoped, *(macro for macro in local.macros if macro.name != item.name)]
        self._place_pending(rank, pending, local, scoped)
        hidden = self._behind_macros(item.text) | {macro.name for macro in scoped}
        scoped, local = self._by_macro(item.targets, hidden - {item.name}, local, scoped)
        text = _Rewriter(item, local, self._known, self.notes).run()
        head, tail = self._around(text, scoped)
        for name in dict.fromkeys(_BODY_MACRO.findall(text)):
            if not re.search(rf"^[ \t]*#[ \t]*undef[ \t]+{name}\b", text, re.MULTILINE):
                tail = f"\n#undef {name}{tail}"
        if optimize:
            head = "\n".join(optimize) + "\n" + head
            tail += '\n#pragma optimize("", on)'
        text = head + "\n".join([*item.lead, text]) + tail
        self._blocks.append((rank, len(self._blocks), text, item.targets))

    def _place_pending(
        self, rank: int, pending: list[Item], local: _Local, scoped: list[Item]
    ) -> None:
        """Write what stands between two functions of a file."""
        for part in pending:
            body = content = self._content(part)
            if part.kind == "func":
                body = _Rewriter(part, local, self._known, self.notes).run()
            around = scoped
            if part.kind == "include":
                # The included text stays as it is, so macros carry its casts.
                body = part.text
                found = str(self.reader.resolve(part.name, self.unit))
                own = {item.name for item in self.reader.items(found)}
                positional, in_force = self._macros_at[part.path, part.start]
                there = [macro for macro in scoped if macro.name not in positional]
                around, _ = self._by_macro(
                    part.targets, self._reached(content) - own, local, [*there, *in_force]
                )
            head, tail = self._around(content, around)
            text = head + "\n".join([*part.lead, body]) + tail
            self._blocks.append((rank, len(self._blocks), text, part.targets))

    def _by_macro(
        self, targets: frozenset[str], names: AbstractSet[str], local: _Local, scoped: list[Item]
    ) -> tuple[list[Item], _Local]:
        """Cast *names* by macros and leave the other names of the file to the text."""
        scoped = scoped.copy()
        inner = _Local(aliases=local.aliases, view=local.view)

        def cast(name: str, text: str) -> None:
            taken = _targets(macro for macro in scoped if macro.name == name)
            if rest := targets - taken:
                scoped.append(Item("define", name, f"#define {name} {text}", rest))

        for name, pair in local.calls.items():
            if name in names:
                cast(name, self._known.cast(pair[0], name, targets))
            else:
                inner.calls[name] = pair
        for name, seen in local.variables.items():
            if name in names:
                cast(name, _cast_variable(name, seen, lvalue=True))
            else:
                inner.variables[name] = seen
        return scoped, inner

    def _content(self, part: Item) -> str:
        """Text of an item; for an include line the C code it stands for."""
        found = self.reader.resolve(part.name, self.unit) if part.kind == "include" else None
        if not found:
            return part.text
        return "\n".join(item.text for item in self.reader.items(found))

    def _around(self, text: str, scoped: list[Item]) -> tuple[str, str]:
        """Lines that set and restore the macros only this file has, as far as *text* uses them."""
        words = self._reached(text)
        # The assembler takes a name, not an expression.
        plain_names = {word for block in _ASSEMBLER.findall(text) for word in identifiers(block)}
        head = tail = ""
        for macro in (macro for macro in scoped if macro.name in words):
            if macro.name in plain_names and f") {macro.name}" in macro.text:
                continue
            test = self._conditions.select(macro.targets, self.domain)
            hidden = self._known.get("define", macro.name, macro.targets)
            undo = [f"#undef {macro.name}"]
            lines = [*undo * bool(hidden), *macro.lead, macro.text]
            back, left = undo.copy(), macro.targets
            for old in hidden:
                if here := old.targets & left:
                    left -= here
                    where = self._conditions.select(here, macro.targets)
                    back += [f"#if {where}", old.text, "#endif"] if where else [old.text]
            if test:
                lines, back = ([f"#if {test}", *block, "#endif"] for block in (lines, back))
            head += "\n".join(lines) + "\n"
            tail = "\n" + "\n".join(back) + tail
        return head, tail

    def _reached(self, text: str) -> frozenset[str]:
        """Names in *text* and in every macro it may expand."""
        return identifiers(text) | self._behind_macros(text)

    def _behind_macros(self, text: str) -> frozenset[str]:
        """Names in the macros *text* may expand."""
        if not self._expands:
            for name, defined in self._macros.items():
                self._expands[name] = frozenset[str]().union(
                    *(identifiers(macro.text) for _path, macro in defined)
                )
            for (space, name), known in self._known.table.items():
                if space == "define":
                    words = (identifiers(macro.text) for macro in known)
                    self._expands[name] = self._expands.get(name, frozenset()).union(*words)
        words, front = set[str](), set(identifiers(text))
        while front:
            found = frozenset[str]().union(*(self._expands.get(name, ()) for name in front))
            front = found - words
            words |= front
        return frozenset(words)

    def _forward(self) -> None:
        """Declare the functions used above their definition that nothing else declares."""
        first: dict[str, float] = {}
        kept = [item for item in self._top["name"] if item.kind == "data"]
        for item in itertools.chain(kept, *self._definitions.values()):
            first.update(dict.fromkeys(self._reached(item.text), -1))
        order = sorted(self._later, key=lambda waiting: waiting[0])
        own = [(place, item) for place, (_rank, item, *_) in enumerate(order)]
        users = [
            *own,
            *((place, part) for place, (_, _, parts, *_) in enumerate(order) for part in parts),
        ]
        ranks = [rank for rank, *_ in order]
        for rank, part in self._between:
            users.append((bisect.bisect_left(ranks, rank) - 0.5, part))
        for rank, item in users:
            for word in self._reached(item.text):
                first[word] = min(rank, first.get(word, rank))
        for rank, item in sorted(own, key=lambda pair: pair[0]):
            if first.get(item.name, rank) >= rank:
                continue
            known = self._known.get("name", item.name, item.targets)
            if _targets(o for o in known if o.kind == "proto") >= item.targets:
                continue
            self._keep(declaration(item))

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
        for name, targets in sorted(self._hidden.items()):
            emit(f"#define {name} {name}_in_header", targets, gap=False)
        close(gap=False)
        for header in self._headers:
            emit(header.text, header.targets, gap=False)
        close(gap=False)
        for name, targets in sorted(self._hidden.items()):
            emit(f"#undef {name}", targets, gap=False)
        close(gap=False)
        for name, targets in self._removed.items():
            emit(f"#undef {name}", targets, gap=False)
        close(gap=False)
        out.append("/* clang-format on */\n")
        for space in ("define", "type", "name"):
            pack = ""
            # An initial value may name what another file declares.
            for item in sorted(self._top[space], key=lambda item: item.kind == "data"):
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
        later: dict[str, Item] = {}
        for variable in reversed(self.variables):
            for item in self._definitions[variable.name]:
                for word in sorted(identifiers(item.text) & later.keys()):
                    head = later[word].text.partition("=")[0].rstrip("; \n")
                    known = self._known.get("name", word, item.targets)
                    if not head.startswith("static") and all(o.kind != "extern" for o in known):
                        emit(f"extern {strip_comments(head)};", later[word].targets, gap=False)
                later[item.name] = item
        for variable in self.variables:
            for item in self._definitions[variable.name]:
                texts: dict[str, set[str]] = defaultdict(set)
                for target in sorted(item.targets):
                    section = variable.sections.get(
                        target, "" if target in self._outside else variable.section
                    )
                    texts[in_section(item.text, item.type, section)].add(target)
                for text, on in texts.items():
                    emit("\n".join([*item.lead, text]), frozenset(on), gap=False)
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
        or register_class(kind) in {"narrow", "float", "double"}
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
    sig = item.sig and replace(
        item.sig, returns=fixed(item.sig.returns), params=tuple(map(fixed, item.sig.params))
    )
    if item.kind != "func":
        return replace(item, name=name, text=fixed(item.text), sig=sig, type=fixed(item.type))
    code = item.text.encode("utf-8", "surrogateescape")
    head, tail = (
        fixed(part.decode("utf-8", "surrogateescape"))
        for part in (code[: item.body - item.start], code[item.body - item.start :])
    )
    body = item.start + len(head.encode("utf-8", "surrogateescape"))
    return replace(item, name=name, text=head + tail, sig=sig, body=body)
