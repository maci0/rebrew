"""Read what the layout model needs from a project: objects, link flags, target image and rows."""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
lazy from collections.abc import Sequence

from rebrew.config import target_module
from rebrew.data.layout import cmake_link_dir, link_objects_in
from rebrew.formats.binary_loader import load_binary
from rebrew.layout.evidence import NativeFunction, NativeImage, NativeVariable, native_functions
from rebrew.layout.link import ENTRY_POINTS
from rebrew.layout.objects import ObjectTables, read_objects
from rebrew.metadata.bindings import read_source_bindings
from rebrew.metadata.data import DATA_METADATA_FILENAME, iter_data_symbols, load_data_document
from rebrew.metadata.functions import load_metadata
from rebrew.utils import rel_display_path, safe_shlex_split
lazy from rebrew.compiler.compile import compile_to_obj
lazy from rebrew.compiler.overrides import resolve_compile_overrides
lazy from rebrew.config import ProjectConfig

_OBJECT = re.compile(r'"([^"]+)"|(\S+)')
_FLAG = re.compile(
    r'(?<!\S)"?[/-](opt|order|include|entry|debug)(?::(@?"[^"]*"|[^\s"]*))?', re.IGNORECASE
)


@dataclass(slots=True)
class Native:
    """The target image with its function and storage rows, both in address order."""

    image: NativeImage
    functions: list[NativeFunction]
    variables: list[NativeVariable]
    opt_ref: bool


@dataclass(slots=True)
class LinkInputs:
    """Objects of one link in command line order, with the flags that change the layout."""

    objects: list[Path]
    opt_ref: bool = True
    #: Whether LINK folds equal functions; None leaves it to *opt_ref*.
    opt_icf: bool | None = None
    order: list[str] = field(default_factory=list)
    roots: tuple[str, ...] = ENTRY_POINTS


def load_native(cfg: ProjectConfig) -> Native:
    """Load the target image and the rows that describe it."""
    info = load_binary(Path(cfg.target_binary))
    if info.format != "pe" or info.arch != "x86_32":
        raise ValueError("the layout model requires an x86_32 PE target")
    module = target_module(cfg)
    functions = native_functions(load_metadata(cfg.metadata_dir, deepcopy=False, slim=True), module)
    variables = [
        NativeVariable(
            va,
            int(row.get("size") or 0),
            str(row.get("link_symbol") or f"_{row.get('name') or ''}"),
            str(row.get("name") or ""),
            str(row.get("type") or ""),
            str(row.get("file") or ""),
        )
        for row_module, va, row in iter_data_symbols(
            load_data_document(cfg.metadata_dir / DATA_METADATA_FILENAME), None, deepcopy=False
        )
        if row_module == module and row.get("storage_kind", "object") in {"object", "literal"}
    ]
    # LINK 6 turns /OPT:REF off when it writes debug information.
    debug = any(entry.kind == "DEBUG_DIR" and entry.size for entry in info.data_directories)
    functions.sort(key=lambda row: row.va)
    variables.sort(key=lambda row: row.va)
    return Native(NativeImage(info), functions, variables, not debug)


def link_inputs(image: Path) -> LinkInputs:
    """Read the objects and flags of the CMake link that writes *image*."""
    build = image.parent
    objects = list(dict.fromkeys(link_objects_in(build, image.name)))
    folders = sorted({path.parent for path in (build / "CMakeFiles").glob("*/objects*.rsp")})
    command = cmake_link_dir(folders, image.name) / "link.txt"
    return parse_link_flags(command.read_text(encoding="utf-8", errors="replace"), objects, build)


def parse_link_flags(command: str, objects: list[Path], folder: Path) -> LinkInputs:
    """Apply the flags of a LINK command line run in *folder* that change the layout."""
    result = LinkInputs(objects)
    roots = list(ENTRY_POINTS)
    debug = False
    explicit: bool | None = None
    for name, raw in _FLAG.findall(command):
        value = raw.replace('"', "")
        match name.lower():
            case "opt":
                for part in value.lower().split(","):
                    match part.partition("=")[0]:
                        case "ref" | "noref":
                            explicit = part == "ref"
                        case "icf" | "noicf":
                            result.opt_icf = part != "noicf"
            case "debug":
                debug = True
            case "include" | "entry" if value:
                roots.append(value if value.startswith("_") else f"_{value}")
            case "order" if value.startswith("@"):
                path = Path(value[1:])
                names = (path if path.is_absolute() else folder / path).read_text(encoding="utf-8")
                # LINK takes C names here and adds the underscore itself.
                order = [line.strip() for line in names.splitlines() if line.strip()]
                result.order = [f"_{n}" if n[0] not in "_?@" else n for n in order]
    result.opt_ref = not debug if explicit is None else explicit
    result.roots = tuple(roots)
    return result


def listed_objects(path: Path) -> LinkInputs:
    """Read an object list: one path per line or a linker response file, with its flags."""
    text = path.read_text(encoding="utf-8")
    names = [quoted or bare for quoted, bare in _OBJECT.findall(text)]
    wanted = [Path(name.replace("\\", "/")) for name in names if name.lower().endswith(".obj")]
    objects = [item if item.is_absolute() else path.parent / item for item in wanted]
    return parse_link_flags(text, list(dict.fromkeys(objects)), path.parent)


def display_path(path: Path, root: Path) -> str:
    """Name an object by its place below the CMake target directory, else below the project."""
    text = path.as_posix()
    head, mark, tail = text.partition(".dir/")
    if mark and "CMakeFiles/" in head and not tail.startswith("__/"):
        return tail
    return rel_display_path(path, root)


def load_objects(objects: list[Path], root: Path) -> ObjectTables:
    """Read the objects of a link; a missing one means that the build is not complete."""
    missing = [path for path in objects if not path.is_file()]
    if missing:
        raise FileNotFoundError(
            f"{len(missing)} of {len(objects)} objects are missing, "
            f"first {display_path(missing[0], root)}: "
            "build the project first"
        )
    if not objects:
        raise FileNotFoundError("the link has no object files")
    tables = read_objects(objects)
    tables.paths = [display_path(path, root) for path in objects]
    return tables


def compile_source(cfg: ProjectConfig, source: Path, folder: Path) -> Path:
    """Compile one project source for the target, with its recorded flags."""
    return _compile(cfg, source, source, folder, [])


def compile_text(
    cfg: ProjectConfig, text: str, path: str, folder: Path, include: Sequence[Path] = ()
) -> Path:
    """Compile *text* as if it were the project file *path*; *include* are more folders."""
    home = cfg.root / path
    copy = Path(tempfile.mkdtemp(dir=folder), home.name)
    copy.write_bytes(text.encode("utf-8", "surrogateescape"))
    # The folder of a new unit may not exist yet; the nearest one above has the same flags.
    beside = next(parent for parent in home.parents if parent.is_dir())
    return _compile(cfg, copy, home, folder, [str(beside), *map(str, include)])


def _compile(
    cfg: ProjectConfig, source: Path, home: Path, folder: Path, include: list[str]
) -> Path:
    bindings = (
        read_source_bindings(
            home,
            target_name=target_module(cfg),
            metadata_dir=cfg.metadata_dir,
            project_root=cfg.root,
        )
        if home.is_file()
        else []
    )
    first = bindings[0] if bindings else None
    toolchain, cflags = resolve_compile_overrides(
        cfg,
        home.parent,
        first.toolchain if first else "",
        first.cflags if first else "",
        first.module if first else "",
    )
    workdir = Path(tempfile.mkdtemp(dir=folder))
    built, error = compile_to_obj(
        cfg,
        source,
        safe_shlex_split(cflags),
        workdir,
        toolchain=toolchain,
        extra_include_dirs=include or None,
    )
    if built is None:
        raise ValueError(f"{rel_display_path(home, cfg.root)}: {error}")
    return Path(built)
