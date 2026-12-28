"""Detect It Easy (diec) backend for toolchain detection."""

from __future__ import annotations

import logging
lazy import json
lazy import os
lazy import re
lazy import shutil
lazy import subprocess
lazy from pathlib import Path

from rebrew.utils import SOURCE_CHECKOUT, run_process_group
lazy from rebrew.utils import argv_operand, truncate_text

lazy from .tables import MSVC_VERSION_HINTS, ToolchainInfo, resolve_pkg_hook

logger = logging.getLogger(__name__)

#: Vendored Detect It Easy in a rebrew source checkout (tools/diec); None in a wheel install.
VENDORED_DIEC = SOURCE_CHECKOUT / "tools" / "diec" / "diec" if SOURCE_CHECKOUT is not None else None

#: The evidence line of a detection that had no Detect It Easy to run.
DIE_UNAVAILABLE = "Detect It Easy not available"


def find_diec() -> Path | None:
    """Locate a runnable ``diec``: PATH first, then the vendored copy."""
    found = shutil.which("diec")
    if found:
        return Path(found)
    if VENDORED_DIEC is not None and VENDORED_DIEC.exists():
        return VENDORED_DIEC
    return None


def diec_env(diec: Path) -> dict[str, str]:
    """Env for running a vendored diec (bundled Qt5/ICU in tools/diec/lib).

    The library search variable differs by platform: ``LD_LIBRARY_PATH`` on
    Linux, ``DYLD_LIBRARY_PATH`` on macOS (dyld ignores ``LD_*``; note SIP
    strips ``DYLD_*`` for system binaries but a vendored diec is not one).
    On Windows there is no such variable — the loader searches the
    executable's directory — so no variable is set rather than a dead
    ``LD_LIBRARY_PATH``.
    """
    from rebrew.utils import process_env_snapshot

    env = process_env_snapshot()
    libdir = diec.parent / "lib"
    if libdir.is_dir():
        import sys

        if sys.platform == "darwin":
            var = "DYLD_LIBRARY_PATH"
        elif sys.platform.startswith("linux"):
            var = "LD_LIBRARY_PATH"
        else:
            return env
        existing = env.get(var, "")
        env[var] = os.pathsep.join((str(libdir), existing)) if existing else str(libdir)
    return env


def run_diec(path: Path, diec: Path | None = None) -> list[dict[str, object]] | None:
    """Run diec and return its ``detects`` list, or None on any failure.

    A vendored diec may abort at startup on hosts with a mismatched Qt —
    that is treated as "diec unavailable" (return None), never an exception.
    """
    if diec is None:
        diec = resolve_pkg_hook(find_diec, _ORIG_FIND_DIEC, "find_diec")()
    if diec is None:
        return None
    runner = resolve_pkg_hook(run_process_group, _ORIG_RUN_PROCESS_GROUP, "run_process_group")
    env_fn = resolve_pkg_hook(diec_env, _ORIG_DIEC_ENV, "diec_env")
    try:
        # The resolved path: Detect It Easy 4.0 prints nothing, exit 0, for a path through a
        # symlinked directory.
        r = runner(
            [str(diec), "-j", "--heuristicscan", argv_operand(path.resolve())],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            env=env_fn(diec),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        # None also means "recognised nothing", so log a failed start: otherwise
        # the era/PDB heuristics pin a profile on partial evidence with no
        # record that the primary detector was skipped.
        logger.warning("diec failed on %s (%s); falling back to the other detectors", path, exc)
        return None
    if r.returncode != 0:
        logger.warning(
            "diec exited %d on %s: %s",
            r.returncode,
            path,
            truncate_text((r.stderr or "").strip(), 200),
        )
        return None
    raw = (r.stdout or "") + (r.stderr or "")
    start = raw.find("{")
    if start < 0:
        # A diec that printed no JSON (abort banner, new output format) is not
        # the same as one that recognised nothing; both mean the primary
        # detector never contributed.
        logger.warning(
            "diec printed no JSON for %s: %s",
            path,
            truncate_text(raw.strip(), 200) or "(empty output)",
        )
        return None
    try:
        data = json.loads(raw[start:])
    except ValueError as exc:
        logger.warning("diec output for %s is not JSON: %s", path, exc)
        return None
    dets = data.get("detects") or []
    if not isinstance(dets, list) or any(not isinstance(det, dict) for det in dets):
        logger.warning("diec output for %s has invalid detection records", path)
        return None
    return dets


_LINKER_ERA_PREFIXES: tuple[tuple[str | tuple[str, ...], str], ...] = (
    (("5.10", "5.11", "5.12"), "MSVC 5.0"),
    ("6.", "MSVC 6.0"),
    ("7.1", "MSVC 7.1"),
    ("7.", "MSVC 7.0"),
    ("8.", "MSVC 8.0"),
    ("9.", "MSVC 9.0"),
    ("10.", "MSVC 10.0"),
    ("11.", "MSVC 11.0"),
)


def linker_era_hint(ver: str) -> str:
    """MSVC era implied by the Microsoft Linker version (a fallback when
    diec misses the compiler record — e.g. explorer.exe on Win2K SP4, which
    only yields a Linker + Installer detection)."""
    return next((hint for prefix, hint in _LINKER_ERA_PREFIXES if ver.startswith(prefix)), "")


def _iter_det_values(dets: list[dict[str, object]]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for det in dets:
        values = det.get("values") or []
        if isinstance(values, list):
            out.extend(v for v in values if isinstance(v, dict))
    return out


def _record_text(string: str) -> str:
    """A record's ``string`` without the type Detect It Easy starts it with ("Compiler: ").

    GCC's ident string names it again: ``MinGW (GCC: (GNU) 13)`` becomes ``MinGW (GCC 13)``.
    Detect It Easy puts the version in parentheses. A version that opens with its own pair
    loses the outer one: ``GCC((Ubuntu 13.3.0) 13.3.0)`` becomes ``GCC (Ubuntu 13.3.0) 13.3.0``.
    """
    text = re.sub(r"^(?:compiler|linker)\s*:\s*", "", string, flags=re.IGNORECASE)
    text = re.sub(r"^GCC\s*\(GCC:\s*", "GCC (", text).replace("GCC: (GNU) ", "GCC ")
    return _range(re.sub(r"^([^()]+?)\s*\((\(.+)\)(?=\[|$)", r"\1 \2", text))


def _range(version: str) -> str:
    """A range of versions as text writes it: Detect It Easy says "3.X" for 3.x."""
    return re.sub(r"(?<=\d\.)X\b", "x", version)


def _is_pe(path: Path) -> bool:
    """Whether *path* has a PE header behind its MZ stub; an unreadable file has none."""
    try:
        with path.open("rb") as handle:
            stub = handle.read(64)
            if len(stub) < 64 or not stub.startswith(b"MZ"):
                return False
            handle.seek(int.from_bytes(stub[60:], "little"))
            return handle.read(4) == b"PE\0\0"
    except OSError:
        return False


def _gcc_version(version: str) -> str:
    """The version in the ident string of GCC: "GCC: (GNU) 13-win32" is 13-win32."""
    return _range(version.removeprefix("GCC:").strip().removeprefix("(GNU)").strip())


def diec_version_hint(dets: list[dict[str, object]]) -> str:
    """Derive a version hint from DIE's compiler/linker version strings."""
    det_values = _iter_det_values(dets)
    for v in det_values:
        name = str(v.get("name") or "")
        ver = str(v.get("version") or "")
        if "Visual C/C++" in name and ver:
            for prefix, hint in MSVC_VERSION_HINTS.items():
                if ver.startswith(prefix):
                    return hint
            return f"MSVC {ver}"
        if "Delphi" in name and ver:
            return f"Borland Delphi {ver}"
        if ("Watcom" in name or "Open Watcom" in name) and ver:
            return f"Watcom C/C++ {ver}"
        if ("Borland C" in name or "Turbo C" in name) and ver:
            return f"Borland C/C++ {ver}"
        if "GNU C" in name or "MinGW" in name:
            if ver:
                return f"GCC {_gcc_version(ver)}".strip()
            return "MinGW GCC" if "MinGW" in name else "GNU C"
    # No compiler record — fall back to the linker version, which still pins
    # the MSVC era.
    era_hint_fn = resolve_pkg_hook(linker_era_hint, _ORIG_LINKER_ERA_HINT, "linker_era_hint")
    for v in det_values:
        if str(v.get("name") or "") == "Microsoft Linker":
            ver = str(v.get("version") or "")
            if ver:
                era = era_hint_fn(ver)
                return f"{era or 'MSVC-era'} (linker {ver})"
    return ""


def detect_with_die(path: Path, diec: Path | None = None) -> ToolchainInfo | None:
    """Detect via Detect It Easy.

    Always returns a ToolchainInfo (never raises): a missing or broken diec
    yields ``family="unknown"`` with evidence explaining the diec status, so
    callers can tell "DIE ran but found nothing" apart from "no diec".
    """
    if diec is None:
        diec = resolve_pkg_hook(find_diec, _ORIG_FIND_DIEC, "find_diec")()
    if diec is None:
        info = ToolchainInfo(detected_by="die")
        info.add(DIE_UNAVAILABLE)
        return info

    run_fn = resolve_pkg_hook(run_diec, _ORIG_RUN_DIEC, "run_diec")
    dets = run_fn(path, diec)
    if not dets:
        info = ToolchainInfo(detected_by="die")
        info.add("Detect It Easy produced no scan result")
        return info

    info = ToolchainInfo(detected_by="die")
    gcc_version = ""
    for v in _iter_det_values(dets):
        vtype = str(v.get("type") or "")
        name = str(v.get("name") or "")
        string = str(v.get("string") or "")
        # Detect It Easy 4.0 spells the type in lowercase ("compiler", "linker").
        if vtype == "compiler":
            info.add(f"Detect It Easy: compiler {_record_text(string) or name}")
            low = name.lower()
            if "visual c/c++" in low or "visual c++" in low:
                info.family = "msvc"
            elif "delphi" in low:
                info.family = "delphi"
            elif "watcom" in low or "open watcom" in low:
                info.family = "watcom"
            elif "borland c" in low or "turbo c" in low:
                info.family = "borlandc"
            elif "gnu" in low or "mingw" in low or "gcc" in low:
                # MinGW is GCC for Windows; any other format came from a GCC for its own system.
                info.family = "mingw" if _is_pe(path) else "gcc"
                gcc_version = _gcc_version(str(v.get("version") or ""))
        elif vtype == "linker":
            info.add(f"Detect It Easy: linker {_record_text(string) or name}")
            low = name.lower()
            if info.family == "unknown" and "turbo linker" in low and "delphi" in low:
                info.family = "delphi"
            elif info.family == "unknown" and "microsoft linker" in low:
                info.family = "msvc"

    if info.family != "unknown":
        info.confidence = "high"
        hint_fn = resolve_pkg_hook(diec_version_hint, _ORIG_DIEC_VERSION_HINT, "diec_version_hint")
        info.version_hint = hint_fn(dets)
        if info.family in ("gcc", "mingw") and gcc_version:
            info.version_hint = f"GCC {gcc_version}"
    else:
        # DIE found no compiler/linker signature (e.g. MinGW GCC PE builds):
        # report the scan; lower backends decide the family.
        info.add("Detect It Easy: no compiler or linker signature")
        info.family = "unknown"
        info.confidence = "low"
    return info


_ORIG_FIND_DIEC = find_diec
_ORIG_DIEC_ENV = diec_env
_ORIG_RUN_DIEC = run_diec
_ORIG_LINKER_ERA_HINT = linker_era_hint
_ORIG_DIEC_VERSION_HINT = diec_version_hint
_ORIG_RUN_PROCESS_GROUP = run_process_group
