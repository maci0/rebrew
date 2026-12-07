"""compiler/tc16.py — Borland 16-bit DOS TCC compile support (Turbo C 2.0 / Turbo C++ 3.1).

The command-line compilers ``TCC.EXE`` (Turbo C 2.0, 1988) and ``TCC.EXE``
(Turbo C++ 3.1, 1992) are 16-bit DOS programs — they run headless under
DOSBox via the shared :mod:`rebrew.compiler.dosbox` runner, mirroring the MSVC 1.52
path (:mod:`rebrew.compiler.msvc16`).  The vendored trees (``borland/2.0-win16``,
``borland/3.1-win16`` under the recompile-toolchains checkout) have
BIN/INCLUDE/LIB at the top after the floppy/``TC/`` wrapper is stripped by
``rebrew toolchain vendor``.

``TCC`` produces Borland 16-bit OMF objects, which rebrew parses via
``rebrew.formats.omf16`` (verified: cdecl prologue + rel16/disp16 slots).

The two compiler generations emit different codegen — a binary built with
Turbo C 2.0 (e.g. 1989-91 games like Commander Keen) will not byte-match a
Turbo C++ 3.1 build, so the version is selectable per compile (``borland-2.0``
vs ``borland-3.1`` profiles).
"""

from __future__ import annotations

from dataclasses import dataclass
lazy from pathlib import Path

from rebrew.errors import RebrewError
lazy from rebrew.compiler.dosbox import (
    STAGED_SOURCE_NAME,
    compile_staged_source,
)

__all__ = ["Tc16Error", "Tc16Result", "compile_c"]

#: Vendored tree name per compiler version.
_TREES = {
    "2.0": "borland/2.0-win16",
    "3.1": "borland/3.1-win16",
}
_DISPLAY = {"2.0": "Turbo C 2.0", "3.1": "Turbo C++ 3.1"}


class Tc16Error(RebrewError, RuntimeError):
    """Turbo C toolchain/DOSBox missing, compile failure, or no object."""


@dataclass
class Tc16Result:
    """A compiled Turbo C object and the compile log that produced it."""

    obj_path: Path
    log: str


def _find_tc16(version: str = "3.1") -> Path:
    """Locate the vendored Borland 16-bit TCC tree (BIN/TCC.EXE present)."""
    from rebrew.compiler.toolchain_paths import toolchains_repo

    tree = _TREES.get(version)
    if tree is None:
        raise Tc16Error(f"unknown Borland TCC version {version!r} (known: {sorted(_TREES)})")
    root = toolchains_repo() / tree / "source"
    tcc = root / "BIN" / "TCC.EXE"
    if not tcc.exists():
        raise Tc16Error(
            f"{_DISPLAY[version]} not vendored — run `rebrew toolchain vendor` "
            f"(expected {tcc} under the recompile-toolchains checkout)"
        )
    return root


def compile_c(
    c_source: str | Path,
    workdir: str | Path | None = None,
    *,
    cflags: list[str] | None = None,
    timeout: int = 240,
    version: str = "3.1",
) -> Tc16Result:
    """Compile a C file to a 16-bit Borland OMF object with TCC.EXE.

    Stages a DOSBox sandbox with the vendored BIN/INCLUDE/LIB symlinked in,
    runs ``TCC -c -I\\INCLUDE`` headless, and returns the produced ``.OBJ``
    (FAT-uppercased name) plus the log.

    Args:
        c_source: Path to the C source (or source text).
        workdir: Sandbox dir (default: this thread's reused
            :func:`rebrew.compiler.dosbox.make_sandbox_dir` dir on real disk, since DOSBox
            breaks on tmpfs mounts; removed at process exit).
        cflags: Extra TCC flags (default ``["-c"]``).
        timeout: DOSBox subprocess timeout.
        version: Borland profile under the vendored tree (``"3.1"``,
            ``"2.0"``) — selects which TCC/INCLUDE/LIB set is staged.

    Raises:
        Tc16Error: toolchain/DOSBox missing, compile failure, or no object.
    """
    flags = cflags if cflags is not None else ["-c"]
    # Flags are spliced into a DOSBox autoexec line, which DOS parses as a
    # batch command: ``&``/``|``/``<``/``>``/``^`` start a new command,
    # ``%`` expands an environment variable, and a quote truncates the
    # argument.  A flag carrying one would run arbitrary DOS commands
    # inside the sandbox instead of reaching TCC.  Refuse, mirroring
    # delphi16's DCC-argument check.
    for flag in flags:
        if not flag or any(ord(ch) < 32 or ch in '&|<>^%"' for ch in flag):
            raise Tc16Error("TCC flag contains DOS command separators or control characters")
    tree = _find_tc16(version)
    cmd = (
        "C:\\BIN\\TCC.EXE "
        + " ".join(flags)
        + f" -I\\INCLUDE -oSRC.OBJ {STAGED_SOURCE_NAME} > C:\\tcout.txt"
    )
    obj, log, src_name = compile_staged_source(
        tree,
        c_source,
        workdir,
        sandbox_prefix="tc16-",
        autoexec=[cmd],
        timeout=timeout,
        log_name="tcout.txt",
        error_type=Tc16Error,
    )
    if obj is None:
        raise Tc16Error(
            f"TCC {version} produced no object for {src_name} "
            f"(staged as {STAGED_SOURCE_NAME}, flags={flags!r}; log below):\n"
            f"{log.strip()}"
        )
    return Tc16Result(obj_path=obj, log=log)
