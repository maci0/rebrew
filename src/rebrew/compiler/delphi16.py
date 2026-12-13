"""Compile Delphi 1.0 Pascal programs through the shipped Docker toolchain."""

from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING
lazy import shutil
lazy import tempfile
lazy from collections.abc import Sequence

from rebrew.errors import RebrewError
lazy from rebrew.compiler.dosbox import (
    make_sandbox_dir,
    read_uppercase,
    remove_sandbox_tree,
    untrack_sandbox,
)
lazy from rebrew.compiler.toolchain import ToolchainError, get_toolchain, run_toolchain
lazy from rebrew.source.discovery import fold_suffix
lazy from rebrew.utils import fold_ident

if TYPE_CHECKING:
    from rebrew.formats.ne_loader import NeFunction

#: Suffixes of the sibling files staged with a program: its source inputs besides the program.
UNIT_SUFFIXES = frozenset({".pas", ".dcu", ".dfm", ".res", ".inc"})


class Delphi16Error(RebrewError, RuntimeError):
    """The Delphi image is unavailable or compilation did not produce valid NE output."""


@dataclass(slots=True)
class Delphi16Result:
    """Artifacts from one fresh whole-program compilation."""

    exe_path: Path
    funcs: list[NeFunction] = field(default_factory=list)
    log: str = ""
    map_path: Path | None = None
    compiler_args: list[str] = field(default_factory=list)


def _is_83_safe(name: str) -> bool:
    base, dot, extension = name.partition(".")
    return bool(
        base
        and len(base) <= 8
        and len(extension) <= 3
        and (not dot or "." not in extension)
        and all(ch.isascii() and (ch.isalnum() or ch in "_.-") for ch in name)
    )


def _stage_unit_sources(source: Path, sandbox: Path) -> None:
    """Stage current sibling units, refusing DOS filename collisions and truncation."""
    staged = {source.name.casefold()}
    for sibling in sorted(source.parent.iterdir()):
        if (
            not sibling.is_file()
            or sibling == source
            or fold_suffix(sibling.suffix) not in UNIT_SUFFIXES
        ):
            continue
        if not _is_83_safe(sibling.name):
            raise Delphi16Error(f"unit {sibling.name} has a basename DOSBox would 8.3-truncate")
        name = sibling.name.casefold()
        if name in staged:
            raise Delphi16Error(f"unit {sibling.name} collides with another DOS filename")
        staged.add(name)
        shutil.copy2(sibling, sandbox / sibling.name)


def _discard_sandbox(path: Path) -> None:
    remove_sandbox_tree(path)
    if not path.exists():
        # A swept build dir is a subdir of a dosbox-tracked base, never the
        # tracked path itself; untracking is a no-op for such paths but
        # keeps the registries honest if a tracked base is ever discarded.
        untrack_sandbox(path)


#: Reused-base subdirectories kept between successful :func:`compile_ne`
#: calls. Without a bound, a long-lived worker (the ops worker loops
#: compilations) accumulates one full result tree per call until process
#: exit, since success deliberately retains the result and the atexit
#: sweep only runs then.
_SANDBOX_KEEP = 4
#: Sandboxes handed to a caller by :func:`compile_ne` and not yet aged out
#: of this registry. A concurrent ``compile_ne`` (verify/ops pool workers
#: share the default reused base) must not sweep a sandbox whose result a
#: peer thread is still reading: the sweep deletes by mtime order, so a
#: just-returned result becomes deletable the moment ``_SANDBOX_KEEP``
#: newer builds land, inside the caller's read window. The registry is
#: the protection window (same lasting-root idiom as the batch compile
#: dirs): a swept-under caller then re-checks ``is_file`` and rebuilds,
#: while a registered result always survives its immediate reads. Capped
#: like ``_BATCH_OBJ_DIRS_MAX`` so one process cannot pin a tree per call.
_SANDBOX_RETURNED_MAX = 64
_RETURNED_SANDBOXES: OrderedDict[Path, None] = OrderedDict()
_SANDBOX_LOCK = threading.Lock()


def _register_returned_sandbox(sandbox: Path) -> None:
    """Record *sandbox* as handed out; oldest registrations age out."""
    with _SANDBOX_LOCK:
        _RETURNED_SANDBOXES[sandbox] = None
        _RETURNED_SANDBOXES.move_to_end(sandbox)
        while len(_RETURNED_SANDBOXES) > _SANDBOX_RETURNED_MAX:
            _RETURNED_SANDBOXES.popitem(last=False)


def _sweep_stale_sandboxes(base: Path, *, keep: Path) -> None:
    """Remove older ``delphi16-build-*`` siblings of *keep* below *base*.

    Both the default reused base and an explicit *workdir* are swept:
    a long-lived caller looping ``compile_ne`` over either retains one
    tree per call otherwise. *keep* is the newest result and is never
    removed here, and neither is any sandbox still registered as
    returned to a caller (see :data:`_RETURNED_SANDBOXES`). The whole
    select-and-delete runs under :data:`_SANDBOX_LOCK` so two concurrent
    sweeps cannot pick overlapping victims or race a registration.
    """
    with _SANDBOX_LOCK:
        protected = set(_RETURNED_SANDBOXES) | {keep}
        _sweep_stale_sandboxes_locked(base, protected=protected)


def _sweep_stale_sandboxes_locked(base: Path, *, protected: set[Path]) -> None:
    """Delete excess unprotected siblings; caller holds :data:`_SANDBOX_LOCK`."""
    try:
        siblings = [p for p in base.glob("delphi16-build-*") if p.is_dir() and p not in protected]
    except OSError:
        return
    excess = len(siblings) + 1 - _SANDBOX_KEEP
    if excess <= 0:
        return
    # mtimes tie on coarse clocks, so order is arbitrary among equals;
    # that only chooses which retained results go, never whether the
    # bound holds or the newest (*keep*) survives. A sibling vanishing
    # between glob and stat reads as oldest (0): it is already gone, so
    # sorting it first and discarding it is a no-op, and one race must
    # not abort the whole sweep silently.

    def _mtime_ns(p: Path) -> int:
        try:
            return p.stat().st_mtime_ns
        except OSError:
            return 0

    siblings.sort(key=lambda p: (_mtime_ns(p), p.name))
    for stale in siblings[:excess]:
        _discard_sandbox(stale)


def compile_ne(
    dpr_source: str | Path,
    workdir: str | Path | None = None,
    *,
    timeout: int = 180,
    units_dir: str | Path | None = None,
    extra_args: Sequence[str] = (),
    dcc_cfg: str | bytes | None = None,
    stage_siblings: bool = True,
    map_file: bool = False,
    execution_backend: str | None = None,
) -> Delphi16Result:
    """Compile a complete Pascal program in the delphi-1.0 Docker image.

    Sources retain their bytes and 8.3 basename; longer program names use
    SRC.DPR. Current sibling units/resources are staged by default. Compiler
    and standard RTL/VCL files come from the image, never a host DOSBox/Wine
    install. An explicit units_dir replaces its library tree.

    Each call gets a fresh input/output directory below workdir, so old
    executables, maps and compiled units cannot satisfy a failed build. The
    returned paths lie in that directory and stay until the caller removes
    it (only the newest few results under either base are kept, then older
    ones are swept; the just-returned result is never swept).
    -B always rebuilds source units. map_file adds -GS to the same invocation,
    preserving every other switch and requiring a newly produced map.

    Returns the executable, optional map, compiler log and discovered native
    NE functions. Compilation alone does not establish a byte-match verdict.
    """
    if isinstance(extra_args, str):
        raise Delphi16Error("extra_args must be a sequence of individual compiler arguments")
    for arg in extra_args:
        if not arg or any(ord(ch) < 32 or ch in '&|<>^%"' for ch in arg):
            raise Delphi16Error(
                "DCC argument contains DOS command separators or control characters"
            )
    source = Path(dpr_source)
    try:
        source_exists = source.is_file()
    except OSError:
        source_exists = False
    if isinstance(dpr_source, Path) and not source_exists:
        raise Delphi16Error(f"source not found: {dpr_source}")
    name = source.name if source_exists else "PROBE.DPR"
    staged_name = name if _is_83_safe(name) else "SRC.DPR"
    payload = (
        source.read_bytes()
        if source_exists
        else str(dpr_source).encode("utf-8", errors="surrogateescape")
    )
    if workdir is None:
        base = make_sandbox_dir("delphi16-")
    else:
        base = Path(workdir)
        base.mkdir(parents=True, exist_ok=True)
    sandbox = Path(tempfile.mkdtemp(prefix="delphi16-build-", dir=base))
    try:
        (sandbox / staged_name).write_bytes(payload)
        if stage_siblings and source_exists:
            _stage_unit_sources(source, sandbox)
        if units_dir is not None:
            library = Path(units_dir)
            if not library.is_dir():
                raise Delphi16Error(f"units directory not found: {library}")
            shutil.copytree(library, sandbox / "DELPHI" / "LIB")
        if dcc_cfg is not None:
            (sandbox / "DCC.CFG").write_bytes(
                dcc_cfg if isinstance(dcc_cfg, bytes) else dcc_cfg.encode("utf-8")
            )
        flags = ["-B", *(arg for arg in extra_args if arg != "-B")]
        if map_file and "-GS" not in flags:
            flags.append("-GS")
        try:
            spec = get_toolchain("delphi-1.0")
            if not spec.image:
                raise Delphi16Error("delphi-1.0 requires a Docker image")
            result = run_toolchain(
                spec,
                [*flags, staged_name],
                workdir=sandbox,
                timeout=timeout,
                execution_backend=execution_backend,
            )
        except ToolchainError as exc:
            raise Delphi16Error(str(exc)) from exc
        log = read_uppercase(sandbox, "dccout.txt") or result.stdout
        if result.returncode != 0:
            raise Delphi16Error(f"DCC failed:\n{log}\n{result.stderr}")
        # Fold (NFC + casefold), not upper: DCC FAT-uppercases its output,
        # but an NFD host name uppercases differently from its NFC spelling.
        stem = fold_ident(Path(staged_name).stem)
        # One listing serves both lookups: the .exe and .map searches each
        # sorted a fresh iterdir() of the same sandbox.
        sandbox_entries = sorted(sandbox.iterdir())
        executable = next((p for p in sandbox_entries if fold_ident(p.name) == f"{stem}.exe"), None)
        if executable is None:
            raise Delphi16Error(f"DCC produced no executable:\n{log}")
        map_path = None
        if map_file:
            map_path = next(
                (p for p in sandbox_entries if fold_ident(p.name) == f"{stem}.map"), None
            )
            if map_path is None:
                raise Delphi16Error(f"DCC produced no requested map:\n{log}")
    except BaseException:
        _discard_sandbox(sandbox)
        raise
    from rebrew.formats.binary_loader import is_ne, load_binary
    from rebrew.formats.ne_loader import enumerate_ne_functions

    try:
        if not is_ne(executable):
            raise Delphi16Error(f"compiled output is not an NE executable: {executable}")
        functions = list(enumerate_ne_functions(load_binary(executable)))
    except BaseException:
        _discard_sandbox(sandbox)
        raise
    # Bound both bases: the default reused base and an explicit workdir a
    # long-lived caller loops over (verify/ops) alike. Without this the
    # explicit case retained one full sandbox per call for the process
    # lifetime; only the newest _SANDBOX_KEEP results stay, and the one
    # just returned is never swept from under its caller.
    _register_returned_sandbox(sandbox)
    _sweep_stale_sandboxes(base, keep=sandbox)
    return Delphi16Result(executable, functions, log, map_path, [*flags, staged_name])


__all__ = ["Delphi16Error", "Delphi16Result", "compile_ne"]
