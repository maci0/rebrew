#!/usr/bin/env -S uv run --frozen --managed-python --python 3.15.2 python
"""Sync compiler flag definitions from decomp.me into rebrew.

Sparse depth-1 fetches one decomp.me commit, reads its flags.py, and generates
src/rebrew/flag_data.py with rebrew's FlagSet/Checkbox classes (decomp.me's
data structure). ``--ref`` pins the upstream commit (40 hex); each run prints
the resolved commit. SOURCE_DATE_EPOCH sets the ``Synced:`` date.

Usage:
    export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
    uv run --frozen --managed-python --python 3.15.2 python tools/sync_decomp_flags.py            # writes flag_data.py
    uv run --frozen --managed-python --python 3.15.2 python tools/sync_decomp_flags.py --dry-run  # print to stdout
    uv run --frozen --managed-python --python 3.15.2 python tools/sync_decomp_flags.py --check    # fail if a sync would change it
    uv run --frozen --managed-python --python 3.15.2 python tools/sync_decomp_flags.py --ref <40-hex-commit>
"""

import argparse
import difflib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
lazy from collections.abc import Sequence
lazy from types import ModuleType

from rebrew.binsync.git import GIT_NETWORK_TIMEOUT
from rebrew.flags import Checkbox, FlagSet

REPO_URL = "https://github.com/decompme/decomp.me.git"
FLAGS_PATH = "backend/coreapp/flags.py"

# The header's moving parts (sync date, resolved commit); --check masks only
# these so another day or a moved branch reports no drift on unchanged input.
_SYNCED_LINE_RE = re.compile(r"(?m)^Synced: \d{4}-\d{2}-\d{2}$")
_COMMIT_LINE_RE = re.compile(r"(?m)^Commit: [0-9a-f]{7,40}$")

# Flag IDs that only exist in MSVC 7.x+ (not available in MSVC 6.0)
MSVC7_ONLY_IDS = {"msvc_fp", "msvc_disable_buffer_security_checks"}

# rebrew-local MSVC6 axes decomp.me lacks, appended after synced entries:
# /Oy (frame-pointer omission; /Oy- keeps it) and /Op (FP consistency).
LOCAL_MSVC_FLAGS = [
    FlagSet(id="msvc_fpo", flags=("/Oy", "/Oy-")),
    Checkbox(id="msvc_fp_consistency", flag="/Op"),
]

# Sweep tiers: which flag IDs to include at each effort level.
# quick:    core code-affecting axes (~fast)
# targeted: core + specific codegen-altering flags (/Oy, /Op)
# normal:   adds codegen, inline, callconv (~moderate)
# thorough: adds alignment + key toggles (~heavy)
# full:     all axes (use with sampling for large spaces)
MSVC_SWEEP_TIERS = {
    "quick": ["msvc_opt_level", "msvc_callconv", "msvc_codegen"],
    "targeted": [
        "msvc_opt_level",
        "msvc_callconv",
        "msvc_codegen",
        "msvc_fpo",
        "msvc_fp_consistency",
    ],
    "normal": [
        "msvc_opt_level",
        "msvc_codegen",
        "msvc_fp",
        "msvc_rtlib",
        "msvc_inline",
        "msvc_callconv",
    ],
    "thorough": [
        "msvc_opt_level",
        "msvc_codegen",
        "msvc_fp",
        "msvc_rtlib",
        "msvc_inline",
        "msvc_callconv",
        "msvc_alignment",
        "msvc_disable_stack_checking",
        "msvc_use_ehsc",
        "msvc_runtime_debug_checks",
    ],
    "full": None,  # None = all axes
}


def clone_decomp_me(tmp_dir: str, ref: str) -> Path:
    """Sparse-fetch decomp.me commit *ref* into tmp_dir, return repo root.

    *ref* must be a full 40-hex commit: a branch or retargetable tag would
    regenerate different ``flag_data.py`` bytes as upstream moves. ``git clone
    --branch`` takes only branch and tag names, so the commit is fetched by id
    into a fresh repository and checked out detached.
    """
    # resolved_commit() records what was checked out for the header stamp.
    if not (len(ref) == 40 and all(c in "0123456789abcdef" for c in ref)):
        raise ValueError(
            f"--ref must be a full 40-hex decomp.me commit, got {ref!r}; "
            "a tag/branch name can be retargeted upstream"
        )
    repo_dir = Path(tmp_dir) / "decomp.me"
    repo_dir.mkdir()
    # Every step carries the HTTPS-only policy: the fetch and the blob:none
    # checkout's lazy blob fetch both reach the remote.
    for step in (
        ["init", "--quiet"],
        ["remote", "add", "origin", REPO_URL],
        ["sparse-checkout", "set", "backend/coreapp"],
        ["fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", ref],
        ["checkout", "--quiet", "--detach", "FETCH_HEAD"],
    ):
        subprocess.run(
            ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", *step],
            cwd=str(repo_dir),
            capture_output=True,
            check=True,
            timeout=GIT_NETWORK_TIMEOUT,
        )
    # A fetch that resolved a different commit than requested (proxy, server
    # or filter quirk) must not stamp/output that tree as *ref*: the header
    # Commit: line and --check would certify the wrong input. Same HEAD==pin
    # refusal as tools/ci_clone_resembl.sh for the sibling checkout.
    actual = resolved_commit(repo_dir)
    if actual != ref:
        raise ValueError(
            f"decomp.me fetch resolved {actual}, not requested ref {ref}; "
            "refusing to sync from a different commit than pinned"
        )
    return repo_dir


def resolved_commit(repo_dir: Path) -> str:
    """Commit the clone actually resolved.

    Printed every run to record which upstream state produced the file.
    """
    result = subprocess.run(
        ["git", "-c", "protocol.allow=never", "rev-parse", "HEAD"],
        cwd=str(repo_dir),
        capture_output=True,
        check=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=GIT_NETWORK_TIMEOUT,
    )
    return result.stdout.strip()


def sync_date() -> str:
    """Date to stamp into the generated header.

    Requires SOURCE_DATE_EPOCH (decimal UTC seconds) for reproducible output.
    """
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    # ASCII digits in datetime range only, matching
    # rebrew.config.env.check_env_source_date_epoch: ``"²".isdigit()`` is true
    # but ``int()`` raises, and past year 9999 ``fromtimestamp``/``strftime`` break.
    significant = epoch.lstrip("0") if epoch.isascii() else ""
    # Bound the value, not digit count (12 digits reach year 33658); same as
    # check_env_source_date_epoch / tools/generate_sbom.py.
    if (
        epoch.isascii()
        and epoch.isdecimal()
        and len(significant) <= 12
        and int(significant or "0") <= 253402300799
    ):
        return datetime.fromtimestamp(int(significant or "0"), UTC).strftime("%Y-%m-%d")
    raise ValueError(
        "SOURCE_DATE_EPOCH must be set (decimal UTC seconds) for a reproducible sync; "
        "the wall clock is not a reproducible timestamp"
    )


def load_flags_module(repo_dir: Path) -> ModuleType:
    """Import decomp.me's flags.py as a module."""
    flags_file = repo_dir / FLAGS_PATH
    if not flags_file.exists():
        raise FileNotFoundError(f"flags.py not found at {flags_file}")

    spec = importlib.util.spec_from_file_location("decomp_flags", str(flags_file))
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module from {flags_file}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def format_flags_list(var_name: str, flag_list: list[Any]) -> str:
    """Format a decomp.me Flags list as Python source using rebrew's classes."""
    lines = [f"{var_name}: Flags = ["]
    for item in flag_list:
        type_name = type(item).__name__
        if type_name == "FlagSet":
            # FlagSet.flags is typed tuple[str, ...]; decomp.me uses lists.
            flags_tuple = tuple(item.flags)
            if len(flags_tuple) <= 4:
                flags_repr = repr(flags_tuple)
                lines.append(f"    FlagSet(id={item.id!r}, flags={flags_repr}),")
            else:
                lines.append("    FlagSet(")
                lines.append(f"        id={item.id!r},")
                lines.append(f"        flags={flags_tuple!r},")
                lines.append("    ),")
        elif type_name == "Checkbox":
            lines.append(f"    Checkbox(id={item.id!r}, flag={item.flag!r}),")
        elif type_name == "LanguageFlagSet":
            # LanguageFlagSet becomes FlagSet; language metadata is unused.
            flag_strs = tuple(item.flags.keys())
            lines.append(f"    FlagSet(id={item.id!r}, flags={flag_strs!r}),")
    lines.append("]")
    return "\n".join(lines)


def count_combos(flag_list: list[Any], tier_ids: Sequence[str] | None = None) -> int:
    """Count flag combinations for a given tier."""
    total = 1
    for item in flag_list:
        if tier_ids is not None and item.id not in tier_ids:
            continue
        type_name = type(item).__name__
        if type_name == "FlagSet":
            total *= len(item.flags) + 1  # +1 for "none"
        elif type_name == "Checkbox":
            total *= 2
        elif type_name == "LanguageFlagSet":
            total *= len(item.flags) + 1
    return total


def generate_flag_data_py(
    msvc_flags: list[Any], msvc6_flags: list[Any], timestamp: str, commit: str = ""
) -> str:
    """Generate the flag_data.py source code."""
    commit_line = f"\nCommit: {commit}" if commit else ""
    header = f'''\
"""Auto-generated compiler flag axes from decomp.me.

Source: {REPO_URL}
  File: {FLAGS_PATH}
Synced: {timestamp}{commit_line}

Do not edit manually — re-run tools/sync_decomp_flags.py to update.
"""

from rebrew.flags import Checkbox, Flags, FlagSet

'''
    body = format_flags_list("COMMON_MSVC_FLAGS", msvc_flags)
    body += "\n\n# MSVC 6.0 — excludes flags only available in 7.x+\n"
    body += format_flags_list("MSVC6_FLAGS", msvc6_flags)

    tiers_lines = []
    tiers_lines.append("")
    tiers_lines.append("")
    tiers_lines.append("# Flag IDs only available in MSVC 7.x+")
    # Sorted tuple in JSON spelling: set repr order follows PYTHONHASHSEED,
    # and tuple repr's single quotes fail the format gate.
    ids = ", ".join(json.dumps(i) for i in sorted(MSVC7_ONLY_IDS))
    tiers_lines.append(f"MSVC7_ONLY_IDS = ({ids})")
    tiers_lines.append("")
    tiers_lines.append("# Sweep tiers — which flag IDs to include per effort level.")
    tiers_lines.append("# quick:    core code-affecting axes (~fast)")
    tiers_lines.append("# targeted: core + specific codegen-altering flags (/Oy, /Op)")
    tiers_lines.append("# normal:   adds codegen, inline, callconv (~moderate)")
    tiers_lines.append("# thorough: adds alignment + key toggles (~heavy)")
    tiers_lines.append("# full:     all axes (use with sampling for large spaces)")
    tiers_lines.append("MSVC_SWEEP_TIERS: dict[str, list[str] | None] = {")
    for tier_name, tier_ids in MSVC_SWEEP_TIERS.items():
        tiers_lines.append(f"    {tier_name!r}: {tier_ids!r},")
    tiers_lines.append("}")
    tiers_lines.append("")

    return header + body + "\n".join(tiers_lines)


#: Marker between generated MSVC sections and hand-maintained families (see flag_data.py).
_PRESERVED_TAIL_MARKER = "# --- Hand-maintained flag families below"


def splice_preserved_tail(generated: str, output_path: Path, *, existing: str | None = None) -> str:
    """Re-append the hand-maintained tail of an existing flag_data.py.

    ``generate_flag_data_py`` rebuilds only the MSVC sections; the
    hand-written Watcom / Borland / MSVC152 / GCC families below the marker
    must survive. Returns *generated* plus the existing tail from the marker,
    or *generated* unchanged when the file is absent or has no marker.

    *existing* lets a caller that already read the committed file (the
    ``--check`` drift diff) reuse it instead of reading the same file twice.
    """
    if existing is None:
        try:
            existing = output_path.read_text(encoding="utf-8")
        except OSError:
            return generated
    marker = existing.find(_PRESERVED_TAIL_MARKER)
    if marker < 0:
        return generated
    tail = existing[marker:]
    return generated.rstrip("\n") + "\n\n" + tail


def drifted_lines(committed: str, generated: str) -> list[str]:
    """Diff of a re-sync against the committed file, or ``[]`` when it is current.

    Masks the ``Synced:`` date and ``Commit:`` stamp on both sides, so only
    the imported flag data is compared.
    """
    return list(
        difflib.unified_diff(
            _COMMIT_LINE_RE.sub(
                "Commit: <sha>", _SYNCED_LINE_RE.sub("Synced: <date>", committed)
            ).splitlines(),
            _COMMIT_LINE_RE.sub(
                "Commit: <sha>", _SYNCED_LINE_RE.sub("Synced: <date>", generated)
            ).splitlines(),
            fromfile="committed",
            tofile="regenerated",
            lineterm="",
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync flags from decomp.me")
    parser.add_argument("--dry-run", action="store_true", help="Print to stdout only")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 when a sync would change the output file (needs network)",
    )
    parser.add_argument(
        "--ref",
        default=None,
        help="40-hex decomp.me commit to sync from (required; Makefile defaults to the Commit: stamp in flag_data.py when present)",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output file (default: src/rebrew/flag_data.py)",
    )
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parent.parent
    output_path = (
        Path(args.output) if args.output else (project_root / "src" / "rebrew" / "flag_data.py")
    )

    if not args.ref:
        parser.error(
            "--ref is required (a 40-hex decomp.me commit); following the remote's "
            "default branch makes the sync non-reproducible"
        )
    source_desc = f"decomp.me@{args.ref}"
    print(f"Cloning {source_desc} (sparse, depth-1)...")
    with tempfile.TemporaryDirectory(prefix="decomp_sync_") as tmp_dir:
        repo_dir = clone_decomp_me(tmp_dir, args.ref)
        print(f"  → Cloned to {repo_dir} at {resolved_commit(repo_dir)}")

        print("Loading flags module...")
        mod = load_flags_module(repo_dir)

        msvc_flags = getattr(mod, "COMMON_MSVC_FLAGS", None)
        if msvc_flags is None:
            print("ERROR: COMMON_MSVC_FLAGS not found in flags.py")
            sys.exit(1)
        # Append the rebrew-local MSVC6 axes decomp.me does not model.
        msvc_flags = list(msvc_flags) + LOCAL_MSVC_FLAGS

        # Drop 7.x-only flags for MSVC6
        msvc6_flags = [item for item in msvc_flags if item.id not in MSVC7_ONLY_IDS]

        print(f"  → MSVC:  {len(msvc_flags)} flag entries")
        print(f"  → MSVC6: {len(msvc6_flags)} flag entries (excluding {MSVC7_ONLY_IDS})")

        # Count combinations per tier
        for tier_name, tier_ids in MSVC_SWEEP_TIERS.items():
            total = count_combos(msvc_flags, tier_ids)
            n_axes = len(tier_ids) if tier_ids else len(msvc_flags)
            print(f"  → {tier_name}: {n_axes} axes, {total:,} combos")

        timestamp = sync_date()
        source = generate_flag_data_py(
            msvc_flags, msvc6_flags, timestamp, resolved_commit(repo_dir)
        )
        # One read serves the tail splice and, under --check, the drift diff.
        try:
            existing_text: str | None = output_path.read_text(encoding="utf-8")
        except OSError:
            existing_text = None
        # Keep hand-maintained families (Watcom/Borland/MSVC152/GCC …): marker to EOF.
        source = splice_preserved_tail(source, output_path, existing=existing_text)

        if args.dry_run:
            print("\n--- Generated flag_data.py ---")
            print(source)
        elif args.check:
            if existing_text is None:
                print(f"ERROR: {output_path} does not exist; run a sync first")
                sys.exit(1)
            diff = drifted_lines(existing_text, source)
            if diff:
                print(f"\nERROR: {output_path} is out of date with {source_desc}:")
                print("\n".join(diff))
                sys.exit(1)
            print(f"\n{output_path} matches {source_desc}")
        else:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            # Atomic replace: a crash mid-write left a torn flag_data.py that
            # import and --check then treated as the synced source.
            from rebrew.utils import atomic_write_text

            atomic_write_text(output_path, source, encoding="utf-8")
            print(f"\nWrote {output_path}")


if __name__ == "__main__":
    main()
